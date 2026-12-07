using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using BlockPost;
using BlockPost.Security;

internal sealed class GatewayOutboundService(GatewayOutboundSettings settings, string exchangeSocket,
    Func<GatewayHybridIdentity> loadIdentity, LearningStore learning, GatewayPeerStore peers,
    BlacklistStore blacklist, int maximumConcurrentTunnels, TimeSpan timeout, string helper,
    Func<CancellationToken, CancellationTokenSource?>? enterOutgoing = null)
{
    private static readonly byte[] Accepted = "HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray();
    private static readonly byte[] BadRequest = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] Forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] BadGateway = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] Unavailable = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();

    public async Task RunAsync(CancellationToken stopping)
    {
        using var sessions = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        using var listener = new TcpListener(IPAddress.Loopback, settings.ListenPort);
        var owned = new HashSet<Task>();
        listener.Start(maximumConcurrentTunnels);
        try
        {
            while (!sessions.IsCancellationRequested)
            {
                TcpClient? local = await listener.AcceptTcpClientAsync(sessions.Token);
                try
                {
                    foreach (Task finished in owned.Where(task => task.IsCompleted).ToArray())
                    {
                        owned.Remove(finished);
                        await finished;
                    }
                    if (owned.Count < maximumConcurrentTunnels)
                    {
                        owned.Add(HandleAsync(local, sessions.Token));
                        local = null;
                    }
                }
                finally { local?.Dispose(); }
            }
        }
        catch (OperationCanceledException) when (sessions.IsCancellationRequested) { }
        finally
        {
            listener.Stop();
            await sessions.CancelAsync();
            await Task.WhenAll(owned);
        }
    }

    private async Task HandleAsync(TcpClient local, CancellationToken stopping)
    {
        using (local)
        {
            NetworkStream stream = local.GetStream();
            string? authority;
            using (var readDeadline = CancellationTokenSource.CreateLinkedTokenSource(stopping))
            {
                readDeadline.CancelAfter(timeout);
                try { authority = await GatewayConnectRequest.ReadAuthorityAsync(stream, readDeadline.Token); }
                catch (InvalidDataException)
                {
                    await WriteErrorAsync(stream, BadRequest, stopping);
                    return;
                }
                catch (Exception error) when (error is IOException or SocketException or OperationCanceledException) { return; }
            }

            if (authority is null)
                return;
            if (!settings.Routes.TryGetValue(authority, out var route))
            {
                await WriteErrorAsync(stream, Forbidden, stopping);
                return;
            }

            bool acknowledged = false;
            try
            {
                using var admission = enterOutgoing?.Invoke(stopping);
                if (enterOutgoing is not null && admission is null)
                {
                    await WriteErrorAsync(stream, Unavailable, stopping);
                    return;
                }
                var lifetime = admission?.Token ?? stopping;
                string binding = string.Join('|', route.Authority, route.Quic?.AbsoluteUri, route.Wss?.AbsoluteUri,
                    route.Tcp?.AbsoluteUri);
                string? pinned = peers.Find("outgoing", binding, route.Route);
                string? configured = route.PeerIdentity;
                if (configured is not null && pinned is not null && configured != pinned)
                    throw new AuthenticationException("Закреплённый ключ не совпадает с текущей настройкой маршрута.");
                string? expected = configured ?? pinned;
                LearningStatus? window = expected is null ? learning.ReadStatus() : null;
                if (window is { IsActive: false })
                    throw new AuthenticationException("Ключ партнёра неизвестен. Откройте окно самообучения.");
                if (expected is not null && IsBlocked(expected))
                    throw new AuthenticationException("Ключ партнёра отозван.");

                using var carrier = await GatewayOutboundTransport.ConnectAsync(route.Quic, route.Wss, route.Tcp,
                    helper, timeout, lifetime);
                using var identity = loadIdentity();
                using var handshake = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
                handshake.CancelAfter(timeout);
                await using var secure = await GatewayHybridChannel.AuthenticateAsync(carrier.Socket, helper, exchangeSocket,
                    identity, expected, server: false, handshake.Token);
                identity.Dispose();
                if (IsBlocked(secure.PeerIdentity))
                    throw new AuthenticationException("Ключ партнёра отозван.");
                await GatewaySecureTunnel.RequestRouteAsync(secure.Stream, route.Route, handshake.Token);
                if (window is not null && learning.ReadStatus() != window)
                    throw new AuthenticationException("Окно самообучения изменилось во время знакомства.");
                peers.Remember("outgoing", binding, route.Route, secure.PeerIdentity);
                await ConfirmAsync(handshake.Token);
                handshake.CancelAfter(Timeout.InfiniteTimeSpan);
                await GatewaySecureTunnel.RelayAsync(secure, local, timeout, lifetime);
                await carrier.CompleteAsync(timeout, lifetime);
            }
            catch (Exception error) when (GatewaySecureTunnel.IsConnectionFailure(error))
            {
                if (!acknowledged)
                    await WriteErrorAsync(stream, BadGateway, stopping);
            }

            Task ConfirmAsync(CancellationToken token)
            {
                // После начала ответа ошибка записи может означать, что клиент уже увидел 200.
                acknowledged = true;
                return stream.WriteAsync(Accepted.AsMemory(), token).AsTask();
            }
        }
    }

    private bool IsBlocked(string signingSpki) => blacklist.Contains("SHA256:" +
        Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(signingSpki))));

    private static async Task WriteErrorAsync(NetworkStream stream, byte[] response, CancellationToken stopping)
    {
        if (stopping.IsCancellationRequested)
            return;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        deadline.CancelAfter(TimeSpan.FromSeconds(1));
        try { await stream.WriteAsync(response, deadline.Token); }
        catch (Exception error) when (error is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
    }
}
