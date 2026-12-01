using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using BlockPost;
using BlockPost.Audit;
using BlockPost.Exchange;
using BlockPost.Installation;
using BlockPost.Security;

internal interface ITunnelHost
{
    InstallationGate Gate { get; }
    void ValidateReadyState(string directory, Guid installationId);
    DailyConnectionJournal OpenJournal();
    IExchangeKeyStore Keys();
}

internal sealed class GatewayTunnelEndpoint(
    ITunnelHost setup,
    GatewayTrustRegistry trust,
    BlacklistStore blacklist,
    ExchangeReplayStore replay,
    TcpRouteTable routes,
    TunnelProtocol protocol,
    Guid installationId,
    int maxHandshakeBytes,
    long maxLifetimeSeconds,
    long allowedClockSkewSeconds,
    TimeSpan connectTimeout,
    int maximumConcurrentTunnels,
    LearningStore? learning = null,
    Func<CancellationToken, CancellationTokenSource?>? enterIncoming = null)
{
    private readonly SemaphoreSlim _active = new(maximumConcurrentTunnels, maximumConcurrentTunnels);

    public Task RunAsync(HttpContext context)
    {
        if (!context.WebSockets.IsWebSocketRequest)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return Task.CompletedTask;
        }
        return RunCoreAsync(() => context.WebSockets.AcceptWebSocketAsync(),
            ConnectionSource.ObserveTrustedUnixProxy(context), context.RequestAborted,
            () => context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable, context.Abort);
    }

    public Task RunDirectAsync(WebSocket socket, IPAddress? remoteIp, CancellationToken stopping) =>
        RunCoreAsync(() => Task.FromResult(socket), new ConnectionSource(remoteIp, null), stopping,
            socket.Abort, socket.Abort);

    private async Task RunCoreAsync(Func<Task<WebSocket>> accept, ConnectionSource source, CancellationToken stopping,
        Action rejectBusy, Action abortBeforeAccept)
    {
        if (!_active.Wait(0))
        {
            rejectBusy();
            return;
        }

        WebSocket? socket = null;
        DailyConnectionJournal? journal = null;
        VerifiedConnectionPeer? peer = null;
        TunnelOpenContent? open = null;
        var occurred = DateTimeOffset.UtcNow;
        var failure = ConnectionRejectionReason.Unavailable;
        bool recorded = false;
        bool completed = false;
        try
        {
            using var admission = enterIncoming?.Invoke(stopping);
            if (enterIncoming is not null && admission is null)
            {
                rejectBusy();
                completed = true;
                return;
            }
            stopping = admission?.Token ?? stopping;
            if (setup.Gate.OpenExisting(setup.ValidateReadyState) != installationId)
                return;
            journal = setup.OpenJournal();
            socket = await accept();

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping);
            deadline.CancelAfter(connectTimeout);
            failure = ConnectionRejectionReason.InvalidEnvelope;
            string openJws = await TunnelPump.ReadHandshakeAsync(socket, maxHandshakeBytes, deadline.Token);
            string keyId = protocol.ReadSigner(openJws);

            failure = ConnectionRejectionReason.Unavailable;
            var trusted = trust.Find(keyId);
            if (trusted is null)
            {
                Record(ConnectionOutcome.Rejected, ConnectionRejectionReason.UnknownPeer);
                return;
            }

            using var gatewayKeys = setup.Keys().Load();
            byte[] publicKey = Convert.FromBase64String(trusted.SigningSpki);
            using var signer = CompactJose.ImportSignatureKey(publicKey);
            string recipientId = CompactJose.GetKeyId(gatewayKeys.ExportEncryptionSpki());
            failure = ConnectionRejectionReason.InvalidSignature;
            var envelope = protocol.VerifyOpen(openJws, signer, keyId, recipientId,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds(), maxLifetimeSeconds, allowedClockSkewSeconds);

            string fingerprint = "SHA256:" + Convert.ToHexString(SHA256.HashData(publicKey));
            peer = new(fingerprint, trusted.Role == TunnelProtocol.ClientRole ? ConnectionPeerRole.Client :
                ConnectionPeerRole.Gateway, trusted.Name);
            failure = ConnectionRejectionReason.Unavailable;
            if (blacklist.Contains(fingerprint))
            {
                Record(ConnectionOutcome.Blocked, ConnectionRejectionReason.Blocklisted);
                return;
            }
            if (!string.Equals(trusted.Role, envelope.Role, StringComparison.Ordinal))
            {
                Record(ConnectionOutcome.Rejected, ConnectionRejectionReason.RoleMismatch);
                return;
            }

            failure = ConnectionRejectionReason.InvalidCiphertext;
            open = protocol.Open(envelope, gatewayKeys.DecryptionKey);
            bool hasRoute = trusted.TcpRoutes?.Contains(open.Route, StringComparer.Ordinal) == true;
            if (!hasRoute && (learning is null || !trusted.IsLearned))
            {
                Record(ConnectionOutcome.Rejected, ConnectionRejectionReason.AccessDenied);
                return;
            }
            if (!routes.TryResolve(open.Route, out var route))
            {
                Record(ConnectionOutcome.Rejected, ConnectionRejectionReason.InvalidRoute);
                return;
            }

            failure = ConnectionRejectionReason.Unavailable;
            deadline.Token.ThrowIfCancellationRequested();
            if (envelope.ExpiresAtUnixSeconds <= DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            {
                Record(ConnectionOutcome.Rejected, ConnectionRejectionReason.InvalidEnvelope);
                return;
            }
            // Запись переживает обрыв TCP и процесса. Новый запрос к backend при
            // потере подтверждения открытия с тем же идентификатором не выполняется.
            if (!replay.TryReserve(keyId, envelope.RequestId, envelope.ExpiresAtUnixSeconds))
            {
                Record(ConnectionOutcome.Rejected, ConnectionRejectionReason.Replay);
                return;
            }

            // Обучение запоминает только настроенный маршрут из проверенного свежего запроса.
            // Хранилище повторно проверяет окно обучения и блэклист перед записью допуска.
            if (!hasRoute && learning?.TryGrantTcp(fingerprint, open.Route) != true)
            {
                if (blacklist.Contains(fingerprint))
                    Record(ConnectionOutcome.Blocked, ConnectionRejectionReason.Blocklisted);
                else
                    Record(ConnectionOutcome.Rejected, ConnectionRejectionReason.AccessDenied);
                return;
            }

            using var backend = new TcpClient();
            await backend.ConnectAsync(route.UpstreamHost, route.UpstreamPort, deadline.Token);
            string sessionId = TunnelProtocol.CreateSessionId();
            string acknowledgement = protocol.SealAccept(new(open.Route, sessionId), envelope.RequestId, openJws,
                open.ReplyKey, gatewayKeys.SigningKey, CompactJose.GetKeyId(gatewayKeys.ExportSigningSpki()));
            using var send = new TunnelFrameCodec(open.ServerToClientKey, sessionId, clientToServer: false);
            using var receive = new TunnelFrameCodec(open.ClientToServerKey, sessionId, clientToServer: true);
            ClearOpenKeys(open);
            open = null;

            Record(ConnectionOutcome.Allowed);
            await TunnelPump.SendHandshakeAsync(socket, acknowledgement, deadline.Token);
            deadline.CancelAfter(Timeout.InfiniteTimeSpan);
            await TunnelPump.RunAsync(socket, backend, send, receive, stopping);
            completed = true;
        }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            // После WebSocket Upgrade наружу не раскрываем причину отказа или ошибки сервиса.
            if (!recorded && journal is not null)
            {
                try { Record(ConnectionOutcome.Rejected, failure); }
                catch (Exception auditError) when (auditError is not OutOfMemoryException) { }
            }
        }
        finally
        {
            if (open is not null)
                ClearOpenKeys(open);
            if (!completed)
            {
                if (socket is null)
                    abortBeforeAccept();
                else
                    socket.Abort();
            }
            socket?.Dispose();
            _active.Release();
        }

        void Record(ConnectionOutcome outcome, ConnectionRejectionReason? reason = null)
        {
            recorded = true;
            journal?.Append(occurred, source, outcome, reason, peer, peer is null ? null : TunnelProtocol.Profile);
        }
    }

    private static void ClearOpenKeys(TunnelOpenContent content)
    {
        CryptographicOperations.ZeroMemory(content.ClientToServerKey);
        CryptographicOperations.ZeroMemory(content.ServerToClientKey);
        CryptographicOperations.ZeroMemory(content.ReplyKey);
    }
}
