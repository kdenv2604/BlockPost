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
    private const byte OpenRoute = 2;
    private const byte LearnRoute = 3;
    private const int MaximumRouteBytes = 128;

    internal static Task RequestRouteAsync(Stream stream, string route, CancellationToken token) =>
        RequestAsync(stream, route, OpenRoute, token);

    internal static Task RequestLearningAsync(Stream stream, string route, CancellationToken token) =>
        RequestAsync(stream, route, LearnRoute, token);

    private static async Task RequestAsync(Stream stream, string route, byte operation, CancellationToken token)
    {
        RequireRoute(route);
        byte[] name = Utf8.GetBytes(route);
        if (name.Length > MaximumRouteBytes)
            throw new InvalidDataException("Слишком длинное имя маршрута.");
        byte[] request = new byte[3 + name.Length];
        request[0] = operation;
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(1), (ushort)name.Length);
        name.CopyTo(request, 3);
        await stream.WriteAsync(request, token);
        byte[] response = new byte[1];
        await stream.ReadExactlyAsync(response, token);
        if (response[0] != operation)
            throw new InvalidDataException("Сосед не подтвердил операцию с маршрутом.");
    }

    internal static async Task<(string Route, bool LearnOnly)> ReadRouteAsync(Stream stream, CancellationToken token)
    {
        byte[] header = new byte[3];
        await stream.ReadExactlyAsync(header, token);
        int length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(1));
        if (header[0] is not (OpenRoute or LearnRoute) || length is 0 or > MaximumRouteBytes)
            throw new InvalidDataException("Недопустимый запрос к маршруту.");
        byte[] name = new byte[length];
        await stream.ReadExactlyAsync(name, token);
        string route = Utf8.GetString(name);
        RequireRoute(route);
        return (route, header[0] == LearnRoute);
    }

    internal static ValueTask ConfirmRouteAsync(Stream stream, CancellationToken token) =>
        stream.WriteAsync(new byte[] { OpenRoute }, token);

    internal static ValueTask ConfirmLearningAsync(Stream stream, CancellationToken token) =>
        stream.WriteAsync(new byte[] { LearnRoute }, token);

    internal static async Task FinishLearningAsync(GatewayPqChannel channel, TimeSpan timeout, CancellationToken token)
    {
        // Знакомство завершается здесь. Его ответ подтверждает только запись кандидата.
        await channel.ShutdownWriteAsync().AsTask().WaitAsync(token);
        if (await channel.Stream.ReadAsync(new byte[1], token) != 0)
            throw new InvalidDataException("После знакомства шлюз передал данные без допуска к маршруту.");
        await channel.CompleteAsync(timeout, token);
    }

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
    TcpRouteTable routes, GatewayTrustRegistry trust, GatewayPeerPolicy policy, GatewayLearningStore learning,
    Func<GatewayPqIdentity> loadIdentity, string helper, string exchangeSocket,
    Func<DailyConnectionJournal> openJournal, TimeSpan timeout, TimeSpan preAuthTimeout,
    int maximumConcurrentTunnels, GatewayPendingHandshakes pending,
    Func<CancellationToken, CancellationTokenSource?> enterIncoming)
{
    private const string WssSubProtocol = "blockpost-inner-stream-v3";
    private const string ProtectionProfile = "blockpost-pq-tls13-v4";
    private readonly SemaphoreSlim _connections = new(maximumConcurrentTunnels, maximumConcurrentTunnels);

    public async Task RunAsync(HttpContext context, CancellationToken stopping)
    {
        if (!context.WebSockets.IsWebSocketRequest || context.WebSockets.WebSocketRequestedProtocols.Count != 1 ||
            !string.Equals(context.WebSockets.WebSocketRequestedProtocols[0], WssSubProtocol, StringComparison.Ordinal))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }
        var source = ConnectionSource.ObserveTrustedUnixProxy(context);
        using var preAuth = pending.TryEnter(source.ForwardedIp ?? source.DirectIp);
        if (preAuth is null)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }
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
        await RunAcceptedAsync(wire, source, preAuth, isWss: true, admission.Token);
    }

    public async Task RunDirectAsync(WebSocket wire, IPAddress? remoteIp, CancellationToken stopping)
    {
        using var preAuth = pending.TryEnter(remoteIp);
        if (preAuth is null)
        {
            wire.Abort();
            return;
        }
        using var admission = enterIncoming(stopping);
        if (admission is null)
            wire.Abort();
        else
            await RunAcceptedAsync(wire, new ConnectionSource(remoteIp, null), preAuth, isWss: false, admission.Token);
    }

    private async Task RunAcceptedAsync(WebSocket wire, ConnectionSource source, IDisposable preAuth, bool isWss,
        CancellationToken stopping)
    {
        var occurred = DateTimeOffset.UtcNow;
        DailyConnectionJournal? journal = null;
        VerifiedConnectionPeer? peer = null;
        bool allowed = false;
        bool learningFinished = false;
        bool activeSlot = false;
        ConnectionRejectionReason reason = ConnectionRejectionReason.Unavailable;
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping);
            deadline.CancelAfter(preAuthTimeout);
            using var identity = loadIdentity();
            var window = learning.ReadStatus();
            journal = openJournal();
            reason = ConnectionRejectionReason.InvalidSignature;
            await using var secure = await GatewayPqChannel.AuthenticateAsync(wire, helper, exchangeSocket,
                identity, expectedIdentity: null, server: true, deadline.Token);
            identity.Dispose();
            byte[] publicKey = Convert.FromBase64String(secure.PeerIdentity);
            string fingerprint = GatewayPeerIdentity.GetFingerprint(GatewayPeerIdentity.ParseReference(secure.PreferredPeerIdentity));
            var trusted = (secure.PeerRoot is { } root
                ? trust.Find(CompactJose.GetKeyId(GatewayPeerIdentity.ParseReference(root.Identity))) : null)
                ?? trust.Find(CompactJose.GetKeyId(publicKey));
            peer = new VerifiedConnectionPeer(fingerprint, ConnectionPeerRole.Gateway, trusted?.Name);
            reason = ConnectionRejectionReason.Blocklisted;
            using var peerLease = policy.Acquire(secure.PeerIdentity, secure.PeerRoot, stopping);
            if (peerLease is null)
                return;
            using var revoked = peerLease.Token.Register(deadline.Cancel);

            reason = ConnectionRejectionReason.InvalidRoute;
            var (requested, learnOnly) = await GatewaySecureTunnel.ReadRouteAsync(secure.Stream, deadline.Token);
            preAuth.Dispose();
            if (!routes.TryResolve(requested, out var route))
                return;

            var remoteIp = source.ForwardedIp ?? source.DirectIp;
            string? observedIp = remoteIp is null ? null :
                (remoteIp.IsIPv4MappedToIPv6 ? remoteIp.MapToIPv4() : remoteIp).ToString();
            string? pinned = observedIp is null ? null : learning.FindApproved("incoming", observedIp, requested);
            // Смена ключа по уже известному адресу требует отдельного решения оператора.
            reason = ConnectionRejectionReason.AccessDenied;
            if (pinned is not null && !secure.MatchesIdentity(pinned))
                return;
            if (trusted is not null && (trusted.Role != PeerRoleNames.Gateway ||
                trusted.TcpRoutes?.Contains(requested, StringComparer.Ordinal) != true))
                return;

            if (learnOnly)
            {
                reason = ConnectionRejectionReason.UnknownPeer;
                if (observedIp is null || window is null ||
                    learning.TryStage(window.Epoch, "incoming", observedIp, requested,
                        secure.PreferredPeerIdentity, remoteIp) != GatewayLearningAdmission.Pending)
                    return;
                reason = ConnectionRejectionReason.PendingApproval;
                await GatewaySecureTunnel.ConfirmLearningAsync(secure.Stream, deadline.Token);
                await GatewaySecureTunnel.FinishLearningAsync(secure, timeout, deadline.Token);
                if (isWss)
                    await secure.CloseWssAsync(timeout, deadline.Token);
                learningFinished = true;
                return;
            }

            if (trusted is null && pinned is null)
            {
                reason = ConnectionRejectionReason.UnknownPeer;
                return;
            }

            reason = ConnectionRejectionReason.Unavailable;
            activeSlot = _connections.Wait(0);
            if (!activeSlot)
                return;
            deadline.CancelAfter(timeout);
            using var backend = new TcpClient();
            await backend.ConnectAsync(route.UpstreamHost, route.UpstreamPort, deadline.Token);
            journal.Append(occurred, source, ConnectionOutcome.Allowed, null, peer, ProtectionProfile);
            allowed = true;
            await GatewaySecureTunnel.ConfirmRouteAsync(secure.Stream, deadline.Token);
            deadline.CancelAfter(Timeout.InfiniteTimeSpan);
            await GatewaySecureTunnel.RelayAsync(secure, backend, timeout, peerLease.Token);
            if (isWss)
                await secure.CloseWssAsync(timeout, peerLease.Token);
        }
        catch (Exception error) when (GatewaySecureTunnel.IsConnectionFailure(error))
        {
            wire.Abort();
        }
        finally
        {
            if (activeSlot)
                _connections.Release();
            if (!allowed)
            {
                if (!learningFinished)
                    wire.Abort();
                try
                {
                    journal?.Append(occurred, source, reason == ConnectionRejectionReason.Blocklisted
                        ? ConnectionOutcome.Blocked : ConnectionOutcome.Rejected, reason, peer,
                        peer is null ? null : ProtectionProfile);
                }
                catch (Exception error) when (GatewaySecureTunnel.IsConnectionFailure(error)) { }
            }
        }
    }
}
