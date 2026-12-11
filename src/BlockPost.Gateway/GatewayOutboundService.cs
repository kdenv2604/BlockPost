using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using BlockPost.Security;

internal sealed class GatewayOutboundService(GatewayOutboundSettings settings, string exchangeSocket,
    Func<GatewayPqIdentity> loadIdentity, GatewayLearningStore learning,
    GatewayPeerPolicy policy, int maximumConcurrentTunnels, TimeSpan timeout, string helper,
    Func<CancellationToken, CancellationTokenSource?>? enterOutgoing = null)
{
    private static readonly byte[] Accepted = "HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray();
    private static readonly byte[] BadRequest = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] ProxyAuthenticationRequired = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"BlockPost\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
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
            (string Authority, bool Authorized)? request;
            using (var readDeadline = CancellationTokenSource.CreateLinkedTokenSource(stopping))
            {
                readDeadline.CancelAfter(timeout);
                try { request = await GatewayConnectRequest.ReadAsync(stream, settings.ProxyAuthorizationHash, readDeadline.Token); }
                catch (InvalidDataException)
                {
                    await WriteErrorAsync(stream, BadRequest, stopping);
                    return;
                }
                catch (Exception error) when (error is IOException or SocketException or OperationCanceledException) { return; }
            }

            if (request is not { } parsed)
                return;
            if (!parsed.Authorized)
            {
                await WriteErrorAsync(stream, ProxyAuthenticationRequired, stopping);
                return;
            }
            if (!settings.Routes.TryGetValue(parsed.Authority, out var route))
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
                string? pinned = learning.FindApproved("outgoing", binding, route.Route);
                string? configured = route.PeerIdentity;
                if (configured is not null && pinned is not null && configured != pinned)
                    throw new AuthenticationException("Закреплённый ключ не совпадает с текущей настройкой маршрута.");
                string? expected = configured ?? pinned;
                var window = expected is null ? learning.ReadStatus() : null;
                if (expected is null && window is null)
                    throw new AuthenticationException("Ключ партнёра неизвестен. Откройте окно самообучения.");
                using var carrier = await GatewayOutboundTransport.ConnectAsync(route.Quic, route.Wss, route.Tcp,
                    helper, timeout, lifetime, settings.ClientIdentity);
                using var identity = loadIdentity();
                using var handshake = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
                handshake.CancelAfter(timeout);
                await using var secure = await GatewayPqChannel.AuthenticateAsync(carrier.Socket, helper, exchangeSocket,
                    identity, expected, server: false, handshake.Token);
                identity.Dispose();
                using var peerLease = policy.Acquire(secure.PeerIdentity, secure.PeerRoot, lifetime);
                if (peerLease is null)
                    throw new AuthenticationException("Удостоверение партнёра отозвано или устарело.");
                using var revoked = peerLease.Token.Register(handshake.Cancel);
                try
                {
                    if (window is not null)
                    {
                        // При первом контакте приложение не получает CONNECT 200. Обе стороны
                        // сохраняют кандидата, затем оператор сверяет и подтверждает отпечатки.
                        await GatewaySecureTunnel.RequestLearningAsync(secure.Stream, route.Route, handshake.Token);
                        await GatewaySecureTunnel.FinishLearningAsync(secure, timeout, handshake.Token);
                        if (learning.TryStage(window.Epoch, "outgoing", binding, route.Route, secure.PreferredPeerIdentity) !=
                            GatewayLearningAdmission.Pending)
                            throw new AuthenticationException("Кандидат не принят в текущем окне знакомства.");
                        if (carrier.IsWss)
                            await secure.CloseWssAsync(timeout, peerLease.Token);
                        await carrier.CompleteAsync(timeout, peerLease.Token);
                        await WriteErrorAsync(stream, Forbidden, stopping);
                        return;
                    }
                    await GatewaySecureTunnel.RequestRouteAsync(secure.Stream, route.Route, handshake.Token);
                    await ConfirmAsync(handshake.Token);
                    handshake.CancelAfter(Timeout.InfiniteTimeSpan);
                    await GatewaySecureTunnel.RelayAsync(secure, local, timeout, peerLease.Token);
                    if (carrier.IsWss)
                        await secure.CloseWssAsync(timeout, peerLease.Token);
                    await carrier.CompleteAsync(timeout, peerLease.Token);
                }
                finally
                {
                    // WSS не владеет трубой внешнего помощника. При отмене закрываем
                    // её до DisposeAsync внутреннего канала, который ждёт чтение из трубы.
                    if (peerLease.Token.IsCancellationRequested)
                        carrier.AbortWssTransport();
                }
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
