using System.Security.Cryptography;
using BlockPost.Installation;

namespace BlockPost.Exchange;

public sealed record PeerIntroductionIdentity(string Name, string? Address);
public sealed record PeerIntroductionWire(string SigningSpki, string Jws);
public sealed record SealedPeerIntroduction(byte[] Body, string Jws, string RequestId);

/// <summary>Знакомство с неизвестным ключом в отдельном назначении профиля BlockPost v1.</summary>
public static class PeerIntroductionProtocol
{
    public const string Path = "/blockpost/v1/introduction";
    public const int MaximumWireBytes = 8192;
    // Раздельный подписанный профиль исключает перенос обычного запроса в знакомство.
    private static readonly ExchangeProtocol Exchange = new(new CompactJose(MaximumWireBytes), "blockpost-introduction-v1");

    public static SealedPeerIntroduction Seal(Uri gateway, string role, PeerIntroductionIdentity identity,
        long issued, long expires, ECDsa signer, RSA recipient, ReadOnlySpan<byte> replyKey)
    {
        ValidateIdentity(identity, role);
        byte[] publicKey = signer.ExportSubjectPublicKeyInfo();
        string requestId = ExchangeProtocol.CreateRequestId();
        byte[] body = CompactJose.Serialize(identity);
        byte[] replyKeyCopy = replyKey.ToArray();
        try
        {
            var request = new RequestContent(gateway.GetLeftPart(UriPartial.Authority), Path, "POST", [], body, replyKeyCopy);
            string jws = Exchange.SealRequest(request, role, requestId, issued, expires,
                signer, CompactJose.GetKeyId(publicKey), recipient, CompactJose.GetKeyId(recipient.ExportSubjectPublicKeyInfo()));
            byte[] wire = CompactJose.Serialize(new PeerIntroductionWire(Convert.ToBase64String(publicKey), jws));
            if (wire.Length > MaximumWireBytes)
                throw new FormatException("Конверт знакомства превышает лимит.");
            return new(wire, jws, requestId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
            CryptographicOperations.ZeroMemory(replyKeyCopy);
        }
    }

    public static byte[] ReadSigningSpki(PeerIntroductionWire wire)
    {
        // SPKI снаружи служит только подсказкой. Его отпечаток должен совпасть с kid,
        // а подпись должна проверяться тем же ключом перед расшифрованием.
        if (wire.SigningSpki.Length is 0 or > 128)
            throw new FormatException("Недопустимый размер открытого ключа знакомства.");
        byte[] spki = Convert.FromBase64String(wire.SigningSpki);
        if (Convert.ToBase64String(spki) != wire.SigningSpki)
            throw new FormatException("Открытый ключ знакомства должен быть в каноническом Base64.");
        return spki;
    }

    public static RequestEnvelope Verify(PeerIntroductionWire wire, ECDsa signer, string keyId,
        string recipientKeyId, long now, long maximumLifetimeSeconds, long allowedClockSkewSeconds) =>
        Exchange.VerifyRequest(wire.Jws, signer, keyId, recipientKeyId, now, maximumLifetimeSeconds, allowedClockSkewSeconds);

    public static PeerIntroductionIdentity Open(RequestEnvelope envelope, RSA recipient, out byte[] replyKey)
    {
        var content = Exchange.OpenRequest(envelope, recipient);
        try
        {
            if (content.Target != Path || content.Method != "POST" || content.Headers.Length != 0)
                throw new FormatException("Конверт предназначен для другого действия BlockPost.");
            var identity = CompactJose.Deserialize<PeerIntroductionIdentity>(content.Body);
            ValidateIdentity(identity, envelope.Role);
            replyKey = content.ReplyKey;
            return identity;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(content.ReplyKey);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(content.Body); }
    }

    public static string SealAcknowledgement(RequestEnvelope envelope, string requestJws, ReadOnlySpan<byte> replyKey,
        ECDsa gatewaySigner) => Exchange.SealReply(new(200, [], []), envelope.RequestId, requestJws, replyKey,
            gatewaySigner, CompactJose.GetKeyId(gatewaySigner.ExportSubjectPublicKeyInfo()));

    public static bool VerifyAcknowledgement(string reply, SealedPeerIntroduction request, ReadOnlySpan<byte> replyKey,
        ECDsa gatewaySigner, string gatewaySignerId)
    {
        var content = Exchange.OpenReply(reply, request.RequestId, request.Jws, replyKey, gatewaySigner, gatewaySignerId);
        CryptographicOperations.ZeroMemory(content.Body);
        return content.StatusCode == 200 && content.Headers.Length == 0 && content.Body.Length == 0;
    }

    private static void ValidateIdentity(PeerIntroductionIdentity identity, string role)
    {
        if (string.IsNullOrWhiteSpace(identity.Name) || identity.Name.Length > 128 || identity.Name.Any(char.IsControl))
            throw new FormatException("Имя узла должно содержать до 128 символов без управляющих знаков.");
        if (identity.Address is { } address && !NodeSettingsStore.IsValidAddress(address) ||
            role == ExchangeProtocol.GatewayRole && identity.Address is null)
            throw new FormatException("Укажите допустимый домен или IP шлюза с необязательным портом.");
    }
}
