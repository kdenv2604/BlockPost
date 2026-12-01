using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BlockPost;
using BlockPost.Audit;
using BlockPost.Exchange;
using Microsoft.AspNetCore.Http.Features;

internal sealed class GatewayIntroductionEndpoint(
    ITunnelHost setup,
    BlacklistStore blacklist,
    LearningStore learning,
    Func<string, bool> hasExplicitTrust,
    Guid installationId,
    long maximumLifetimeSeconds,
    long allowedClockSkewSeconds,
    TimeSpan timeout,
    string? gatewayTcpRoute = null)
{
    public async Task<IResult> IntroduceAsync(HttpContext context)
    {
        const int maximum = PeerIntroductionProtocol.MaximumWireBytes;
        try
        {
            if (setup.Gate.OpenExisting(setup.ValidateReadyState) != installationId)
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            if (!learning.ReadStatus().IsActive)
                return Results.NotFound();
            if (!string.Equals(context.Request.ContentType, "application/json", StringComparison.OrdinalIgnoreCase) ||
                context.Request.Headers.ContainsKey("Content-Encoding"))
                return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
            if (context.Request.QueryString.HasValue)
                return Results.BadRequest();
            if (context.Request.ContentLength > maximum)
                return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                limit.MaxRequestBodySize = maximum;

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            deadline.CancelAfter(timeout);
            byte[] request = new byte[maximum + 1];
            int length = await context.Request.Body.ReadAtLeastAsync(request, request.Length, false, deadline.Token);
            if (length > maximum)
                return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
            var wire = CompactJose.Deserialize<PeerIntroductionWire>(request.AsSpan(0, length));
            byte[] spki = PeerIntroductionProtocol.ReadSigningSpki(wire);
            string keyId = CompactJose.GetKeyId(spki);
            using var signer = CompactJose.ImportSignatureKey(spki);
            using var keys = setup.Keys().Load();
            var envelope = PeerIntroductionProtocol.Verify(wire, signer, keyId,
                CompactJose.GetKeyId(keys.ExportEncryptionSpki()), DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                maximumLifetimeSeconds, allowedClockSkewSeconds);
            if (gatewayTcpRoute is not null && envelope.Role != ExchangeProtocol.GatewayRole)
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            string fingerprint = "SHA256:" + Convert.ToHexString(SHA256.HashData(spki));
            var occurred = DateTimeOffset.UtcNow;
            var source = ConnectionSource.ObserveTrustedUnixProxy(context);
            var role = envelope.Role == ExchangeProtocol.ClientRole ? ConnectionPeerRole.Client : ConnectionPeerRole.Gateway;
            var verifiedPeer = new VerifiedConnectionPeer(fingerprint, role);
            if (blacklist.Contains(fingerprint))
            {
                // Закрываем соединение даже при недоступном журнале. Имя заблокированного узла не расшифровываем.
                try
                {
                    setup.OpenJournal().Append(occurred, source, ConnectionOutcome.Blocked,
                        ConnectionRejectionReason.Blocklisted, verifiedPeer, ExchangeProtocol.Profile);
                }
                finally { context.Abort(); }
                return Results.Empty;
            }
            // Явно настроенный допуск имеет приоритет. Обучение не выдаёт этому ключу запасные права.
            if (hasExplicitTrust(keyId))
                return Results.Conflict();

            var peer = PeerIntroductionProtocol.Open(envelope, keys.DecryptionKey, out var replyKey);
            try
            {
                deadline.Token.ThrowIfCancellationRequested();
                if (envelope.ExpiresAtUnixSeconds <= DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                    return Results.BadRequest();

                // У Gateway отдельный доверенный вход и один заранее настроенный маршрут.
                // В общем Server маршрут по-прежнему проверяется первым отдельным запросом.
                if (!learning.TryRecordVerified(wire.SigningSpki, envelope.Role, peer.Name, peer.Address,
                    (source.ForwardedIp ?? source.DirectIp)?.ToString(), ExchangeProtocol.Profile,
                    envelope.RequestId, envelope.IssuedAtUnixSeconds, gatewayTcpRoute))
                    return Results.StatusCode(StatusCodes.Status403Forbidden);

                setup.OpenJournal().Append(occurred, source, ConnectionOutcome.Allowed,
                    peer: verifiedPeer with { Name = peer.Name, Address = peer.Address }, protectionProfile: ExchangeProtocol.Profile);
                string reply = PeerIntroductionProtocol.SealAcknowledgement(envelope, wire.Jws, replyKey, keys.SigningKey);
                return Results.Text(reply, "application/jose", Encoding.ASCII);
            }
            finally { CryptographicOperations.ZeroMemory(replyKey); }
        }
        catch (BadHttpRequestException error) when (error.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }
        catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
        {
            return Results.StatusCode(StatusCodes.Status408RequestTimeout);
        }
        catch (Exception error) when (error is FormatException or JsonException or CryptographicException or ArgumentException)
        {
            return Results.BadRequest();
        }
        catch (Exception error) when (error is InvalidOperationException or IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }
}
