using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BlockPost;
using BlockPost.Audit;
using BlockPost.Exchange;
using BlockPost.Installation;
using Microsoft.AspNetCore.Http.Features;

internal sealed class GatewayExchangeEndpoint(
    ServerSetup setup,
    GatewayTrustRegistry trust,
    BlacklistStore blacklist,
    ExchangeReplayStore replay,
    AstraUpstream upstream,
    ExchangeProtocol protocol,
    Guid installationId,
    int maximumEnvelopeBytes,
    long maximumLifetimeSeconds,
    long allowedClockSkewSeconds,
    TimeSpan upstreamTimeout,
    LearningStore? learning = null,
    TransferLimits? transferLimits = null)
{
    public async Task<IResult> Exchange(HttpContext context, IReadOnlySet<string>? wanKeyIds = null)
    {
        if (!string.Equals(context.Request.ContentType, "application/jose", StringComparison.OrdinalIgnoreCase))
            return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
        if (context.Request.ContentLength > maximumEnvelopeBytes)
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
            limit.MaxRequestBodySize = maximumEnvelopeBytes;

        DailyConnectionJournal journal;
        try
        {
            if (setup.Gate.OpenExisting(setup.ValidateReadyState) != installationId)
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            journal = setup.OpenJournal(setup.Settings().Load());
        }
        catch (InstallationStateException) { return Results.StatusCode(StatusCodes.Status503ServiceUnavailable); }

        var occurred = DateTimeOffset.UtcNow;
        var source = ConnectionSource.ObserveTrustedUnixProxy(context);
        VerifiedConnectionPeer? peer = null;
        RequestContent? content = null;
        string jws;
        string keyId;
        try
        {
            using var inputDeadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            inputDeadline.CancelAfter(upstreamTimeout);
            jws = await ReadRequest(context.Request, maximumEnvelopeBytes, inputDeadline.Token);
            keyId = protocol.ReadSigner(jws);
        }
        catch (BadHttpRequestException error) when (error.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return Reject(ConnectionRejectionReason.InvalidEnvelope, StatusCodes.Status413PayloadTooLarge);
        }
        catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
        {
            return Reject(ConnectionRejectionReason.InvalidEnvelope, StatusCodes.Status408RequestTimeout);
        }
        catch (Exception error) when (IsInvalidMessage(error))
        {
            return Reject(ConnectionRejectionReason.InvalidEnvelope, StatusCodes.Status400BadRequest);
        }
        GatewayTrustEntry? trusted;
        try { trusted = trust.Find(keyId, wanKeyIds); }
        catch (Exception error) when (IsInvalidMessage(error) || error is IOException or UnauthorizedAccessException)
        {
            return Reject(ConnectionRejectionReason.Unavailable, StatusCodes.Status503ServiceUnavailable);
        }
        if (trusted is null)
            return Reject(ConnectionRejectionReason.UnknownPeer, StatusCodes.Status403Forbidden);

        using var gatewayKeys = setup.Keys().Load();
        var publicKey = Convert.FromBase64String(trusted.SigningSpki);
        using var signer = CompactJose.ImportSignatureKey(publicKey);
        var recipientId = CompactJose.GetKeyId(gatewayKeys.ExportEncryptionSpki());
        RequestEnvelope envelope;
        try
        {
            envelope = protocol.VerifyRequest(jws, signer, keyId, recipientId, DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                maximumLifetimeSeconds, allowedClockSkewSeconds);
        }
        catch (Exception error) when (IsInvalidMessage(error))
        {
            return Reject(ConnectionRejectionReason.InvalidSignature, StatusCodes.Status400BadRequest);
        }

        var fingerprint = "SHA256:" + Convert.ToHexString(SHA256.HashData(publicKey));
        peer = new VerifiedConnectionPeer(fingerprint,
            trusted.Role == ExchangeProtocol.ClientRole ? ConnectionPeerRole.Client : ConnectionPeerRole.Gateway, trusted.Name);
        if (blacklist.Contains(fingerprint))
            return BlockPeer();
        if (!string.Equals(trusted.Role, envelope.Role, StringComparison.Ordinal))
            return Reject(ConnectionRejectionReason.RoleMismatch, StatusCodes.Status403Forbidden);

        try
        {
            try { content = protocol.OpenRequest(envelope, gatewayKeys.DecryptionKey); }
            catch (Exception error) when (IsInvalidMessage(error))
            {
                return Reject(ConnectionRejectionReason.InvalidCiphertext, StatusCodes.Status400BadRequest);
            }
            bool needsGrant = !trusted.Origins.Contains(content.Origin, StringComparer.Ordinal);
            if (needsGrant && (!trusted.IsLearned || learning is null))
                return Reject(ConnectionRejectionReason.AccessDenied, StatusCodes.Status403Forbidden);

            HttpRequestMessage upstreamRequest;
            try { upstreamRequest = upstream.Prepare(content); }
            catch (Exception error) when (IsInvalidMessage(error))
            {
                return Reject(ConnectionRejectionReason.InvalidRoute, StatusCodes.Status400BadRequest);
            }
            using (upstreamRequest)
            {
                if (envelope.ExpiresAtUnixSeconds < DateTimeOffset.UtcNow.ToUnixTimeSeconds() - allowedClockSkewSeconds)
                    return Reject(ConnectionRejectionReason.InvalidEnvelope, StatusCodes.Status400BadRequest);
                if (transferLimits?.HasActiveOutbound() == true)
                {
                    // Запрос уже проверен. Возвращаем подписанный отказ до резервирования
                    // идентификатора, чтобы занятый шлюз не превращал его в повтор.
                    journal.Append(occurred, source, ConnectionOutcome.Rejected, ConnectionRejectionReason.Unavailable,
                        peer, ExchangeProtocol.Profile);
                    return Reply(new ReplyContent(StatusCodes.Status503ServiceUnavailable, [], []));
                }
                if (!replay.TryReserve(keyId, envelope.RequestId, envelope.ExpiresAtUnixSeconds))
                    return Reject(ConnectionRejectionReason.Replay, StatusCodes.Status409Conflict);

                if (needsGrant && learning is not null)
                {
                    // К этому моменту адрес сопоставлен с маршрутом шлюза, а запрос зарезервирован как свежий.
                    context.RequestAborted.ThrowIfCancellationRequested();
                    try
                    {
                        if (!learning.TryGrantHttp(fingerprint, content.Origin))
                        {
                            if (!blacklist.Contains(fingerprint))
                                return Reject(ConnectionRejectionReason.AccessDenied, StatusCodes.Status403Forbidden);
                            return BlockPeer();
                        }
                    }
                    catch (Exception error) when (error is IOException or InvalidDataException or
                        UnauthorizedAccessException or InvalidOperationException)
                    {
                        return Reject(ConnectionRejectionReason.Unavailable, StatusCodes.Status503ServiceUnavailable);
                    }
                }

                journal.Append(occurred, source, ConnectionOutcome.Allowed, peer: peer,
                    protectionProfile: ExchangeProtocol.Profile);
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
                deadline.CancelAfter(upstreamTimeout);
                ReplyContent reply;
                try { reply = await upstream.SendAsync(upstreamRequest, deadline.Token); }
                catch (Exception error) when (error is HttpRequestException or IOException or
                    InvalidDataException or OperationCanceledException)
                {
                    // Идентификатор зарезервирован. При потере ответа отправка не повторяется.
                    reply = new ReplyContent(StatusCodes.Status502BadGateway,
                        [new ExchangeHeader("Content-Type", "text/plain; charset=utf-8")],
                        Encoding.UTF8.GetBytes("Результат запроса неизвестен."));
                }
                return Reply(reply);
            }

            IResult Reply(ReplyContent reply)
            {
                var replyJws = protocol.SealReply(reply, envelope.RequestId, jws, content.ReplyKey,
                    gatewayKeys.SigningKey, CompactJose.GetKeyId(gatewayKeys.ExportSigningSpki()));
                return Results.Text(replyJws, "application/jose", Encoding.ASCII);
            }
        }
        finally
        {
            if (content is not null)
                CryptographicOperations.ZeroMemory(content.ReplyKey);
        }

        IResult Reject(ConnectionRejectionReason reason, int status)
        {
            journal.Append(occurred, source, ConnectionOutcome.Rejected, reason, peer,
                peer is null ? null : ExchangeProtocol.Profile);
            return Results.StatusCode(status);
        }

        IResult BlockPeer()
        {
            // Закрываем соединение, даже если запись о блокировке не удалось сохранить.
            try { journal.Append(occurred, source, ConnectionOutcome.Blocked, ConnectionRejectionReason.Blocklisted, peer, ExchangeProtocol.Profile); }
            finally { context.Abort(); }
            return Results.Empty;
        }
    }

    private static async Task<string> ReadRequest(HttpRequest request, int maximum, CancellationToken cancellationToken)
    {
        using var body = new MemoryStream();
        var bytes = new byte[8192];
        for (;;)
        {
            int remaining = Math.Min(bytes.Length, maximum - (int)body.Length + 1);
            int size = await request.Body.ReadAsync(bytes.AsMemory(0, remaining), cancellationToken);
            if (size == 0)
                break;
            if (body.Length + size > maximum)
                throw new BadHttpRequestException("Конверт превышает лимит.", StatusCodes.Status413PayloadTooLarge);
            if (!Ascii.IsValid(bytes.AsSpan(0, size)))
                throw new InvalidDataException("Требуется ASCII-конверт.");
            body.Write(bytes, 0, size);
        }
        if (body.Length == 0)
            throw new InvalidDataException("Требуется ASCII-конверт.");
        return Encoding.ASCII.GetString(body.GetBuffer(), 0, (int)body.Length);
    }

    private static bool IsInvalidMessage(Exception error) =>
        error is FormatException or JsonException or CryptographicException or ArgumentException or InvalidDataException;
}
