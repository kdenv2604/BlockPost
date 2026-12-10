using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using BlockPost;
using BlockPost.Audit;
using BlockPost.Exchange;
using BlockPost.Security;

internal static class GatewaySecureTunnel
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private const byte OpenVersion = 2;
    private const int MaximumRouteBytes = 128;

    internal static async Task RequestRouteAsync(Stream stream, string route, CancellationToken token)
    {
        RequireRoute(route);
        byte[] name = Utf8.GetBytes(route);
        if (name.Length > MaximumRouteBytes)
            throw new InvalidDataException("Слишком длинное имя маршрута.");
        byte[] request = new byte[3 + name.Length];
        request[0] = OpenVersion;
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(1), (ushort)name.Length);
        name.CopyTo(request, 3);
        await stream.WriteAsync(request, token);
        byte[] response = new byte[1];
        await stream.ReadExactlyAsync(response, token);
        if (response[0] != OpenVersion)
            throw new InvalidDataException("Сосед не подтвердил открытие маршрута.");
    }

    internal static async Task<string> ReadRouteAsync(Stream stream, CancellationToken token)
    {
        byte[] header = new byte[3];
        await stream.ReadExactlyAsync(header, token);
        int length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(1));
        if (header[0] != OpenVersion || length is 0 or > MaximumRouteBytes)
            throw new InvalidDataException("Недопустимый запрос открытия маршрута.");
        byte[] name = new byte[length];
        await stream.ReadExactlyAsync(name, token);
        string route = Utf8.GetString(name);
        RequireRoute(route);
        return route;
    }

    internal static ValueTask ConfirmRouteAsync(Stream stream, CancellationToken token) =>
        stream.WriteAsync(new byte[] { OpenVersion }, token);

    internal static void RequireRoute(string route)
    {
        if (string.IsNullOrWhiteSpace(route) || route.Any(character => char.IsControl(character) || char.IsWhiteSpace(character)))
            throw new FormatException("Требуется непустой идентификатор маршрута без пробельных и управляющих символов.");
    }

    internal static async Task RelayAsync(GatewayPqChannel channel, TcpClient socket, TimeSpan timeout,
        CancellationToken token)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(token);
        Stream local = socket.GetStream();
        // TLS close_notify закрывает только отправку. Ответ после EOF запроса по-прежнему читается.
        Task toPeer = SendAsync();
        Task fromPeer = ReceiveAsync();
        try
        {
            await (await Task.WhenAny(toPeer, fromPeer).WaitAsync(lifetime.Token));
            await Task.WhenAll(toPeer, fromPeer).WaitAsync(lifetime.Token);
            await channel.CompleteAsync(timeout, lifetime.Token);
        }
        catch
        {
            // Закрытие помощника прерывает чтение анонимного канала даже при отмене на Windows.
            channel.Abort();
            throw;
        }
        finally
        {
            await lifetime.CancelAsync();
            try { await Task.WhenAll(toPeer, fromPeer); }
            catch (Exception error) when (IsConnectionFailure(error)) { }
        }

        async Task SendAsync()
        {
            await local.CopyToAsync(channel.Stream, lifetime.Token);
            await channel.ShutdownWriteAsync().AsTask().WaitAsync(lifetime.Token);
        }

        async Task ReceiveAsync()
        {
            await channel.Stream.CopyToAsync(local, lifetime.Token);
            socket.Client.Shutdown(SocketShutdown.Send);
        }
    }

    internal static bool IsConnectionFailure(Exception error) => error is IOException or SocketException or
        WebSocketException or HttpRequestException or AuthenticationException or CryptographicException or
        InvalidDataException or ArgumentException or InvalidOperationException or UnauthorizedAccessException or
        FormatException or OperationCanceledException or TimeoutException;
}

internal sealed class GatewaySecureInbound(
    TcpRouteTable routes, GatewayTrustRegistry trust, BlacklistStore blacklist, LearningStore learning,
    GatewayPeerStore peers, Func<GatewayPqIdentity> loadIdentity, string helper, string exchangeSocket,
    Func<DailyConnectionJournal> openJournal, TimeSpan timeout,
    int maximumConcurrentTunnels, Func<CancellationToken, CancellationTokenSource?> enterIncoming)
{
    private const string WssSubProtocol = "blockpost-inner-stream-v3";
    private readonly SemaphoreSlim _connections = new(maximumConcurrentTunnels, maximumConcurrentTunnels);

    public async Task RunAsync(HttpContext context, CancellationToken stopping)
    {
        if (!context.WebSockets.IsWebSocketRequest || context.WebSockets.WebSocketRequestedProtocols.Count != 1 ||
            !string.Equals(context.WebSockets.WebSocketRequestedProtocols[0], WssSubProtocol, StringComparison.Ordinal))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
        if (!_connections.Wait(0))
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }
        try
        {
            context.RequestAborted.ThrowIfCancellationRequested();
            using var admission = enterIncoming(stopping);
            if (admission is null)
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }
            using var wire = await context.WebSockets.AcceptWebSocketAsync(WssSubProtocol);
            // После Upgrade удалённый FIN может отменить HTTP-запрос раньше, чем
            // придут уже прочитанные WebSocket-кадры. Завершение проверяет TLS внутри туннеля,
            // а отзывать допуск и останавливать сеанс по-прежнему может служба.
            await RunAcceptedAsync(wire, ConnectionSource.ObserveTrustedUnixProxy(context), admission.Token);
        }
        finally { _connections.Release(); }
    }

    public async Task RunDirectAsync(WebSocket wire, IPAddress? remoteIp, CancellationToken stopping)
    {
        if (!_connections.Wait(0))
        {
            wire.Abort();
            return;
        }
        try
        {
            using var admission = enterIncoming(stopping);
            if (admission is null)
                wire.Abort();
            else
                await RunAcceptedAsync(wire, new ConnectionSource(remoteIp, null), admission.Token);
        }
        finally { _connections.Release(); }
    }

    private async Task RunAcceptedAsync(WebSocket wire, ConnectionSource source, CancellationToken stopping)
    {
        var occurred = DateTimeOffset.UtcNow;
        DailyConnectionJournal? journal = null;
        VerifiedConnectionPeer? peer = null;
        bool allowed = false;
        ConnectionRejectionReason reason = ConnectionRejectionReason.Unavailable;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping);
            deadline.CancelAfter(timeout);
            using var identity = loadIdentity();
            journal = openJournal();
            reason = ConnectionRejectionReason.InvalidSignature;
            await using var secure = await GatewayPqChannel.AuthenticateAsync(wire, helper, exchangeSocket,
                identity, expectedIdentity: null, server: true, deadline.Token);
            identity.Dispose();
            byte[] publicKey = Convert.FromBase64String(secure.PeerIdentity);
            string fingerprint = "SHA256:" + Convert.ToHexString(SHA256.HashData(publicKey));
            var trusted = trust.Find(CompactJose.GetKeyId(publicKey));
            peer = new VerifiedConnectionPeer(fingerprint, ConnectionPeerRole.Gateway, trusted?.Name);
            reason = ConnectionRejectionReason.Blocklisted;
            if (blacklist.Contains(fingerprint))
                return;

            reason = ConnectionRejectionReason.InvalidRoute;
            string requested = await GatewaySecureTunnel.ReadRouteAsync(secure.Stream, deadline.Token);
            if (!routes.TryResolve(requested, out var route))
                return;

            var remoteIp = source.ForwardedIp ?? source.DirectIp;
            string? observedIp = remoteIp is null ? null :
                (remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp).ToString();
            string? pinned = observedIp is null ? null : peers.Find("incoming", observedIp, requested);
            // Смена ключа по уже известному адресу требует отдельного решения оператора.
            reason = ConnectionRejectionReason.InvalidSignature;
            if (pinned is not null && pinned != secure.PeerIdentity)
                return;
            reason = ConnectionRejectionReason.AccessDenied;
            if (trusted is not null && (trusted.Role != PeerRoleNames.Gateway ||
                trusted.TcpRoutes?.Contains(requested, StringComparer.Ordinal) != true))
                return;
            LearningStatus? window = null;
            if (trusted is null && pinned is null)
            {
                reason = ConnectionRejectionReason.UnknownPeer;
                window = learning.ReadStatus();
                if (!window.IsActive || observedIp is null)
                    return;
            }

            reason = ConnectionRejectionReason.Unavailable;
            using var backend = new TcpClient();
            await backend.ConnectAsync(route.UpstreamHost, route.UpstreamPort, deadline.Token);
            if (window is not null)
            {
                // Разрешается только локально опубликованный маршрут. Когда окно меняется,
                // текущий запрос не должен оставить новый допуск после его закрытия.
                if (learning.ReadStatus() != window || blacklist.Contains(fingerprint))
                {
                    reason = ConnectionRejectionReason.AccessDenied;
                    return;
                }
                peers.Remember("incoming", observedIp!, requested, secure.PeerIdentity);
            }
            journal.Append(occurred, source, ConnectionOutcome.Allowed, null, peer, "blockpost-pq-tls13-v3");
            allowed = true;
            await GatewaySecureTunnel.ConfirmRouteAsync(secure.Stream, deadline.Token);
            deadline.CancelAfter(Timeout.InfiniteTimeSpan);
            await GatewaySecureTunnel.RelayAsync(secure, backend, timeout, stopping);
        }
        catch (Exception error) when (GatewaySecureTunnel.IsConnectionFailure(error))
        {
            wire.Abort();
        }
        finally
        {
            if (!allowed)
            {
                wire.Abort();
                try
                {
                    journal?.Append(occurred, source, reason == ConnectionRejectionReason.Blocklisted
                        ? ConnectionOutcome.Blocked : ConnectionOutcome.Rejected, reason, peer,
                        peer is null ? null : "blockpost-pq-tls13-v3");
                }
                catch (Exception error) when (GatewaySecureTunnel.IsConnectionFailure(error)) { }
            }
        }
    }
}
