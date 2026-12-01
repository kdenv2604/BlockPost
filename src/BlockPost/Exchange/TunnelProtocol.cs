using System.Security.Cryptography;

namespace BlockPost.Exchange;

public sealed record TunnelOpenEnvelope(string Profile, string Role, string RecipientKeyId, string RequestId,
    long IssuedAtUnixSeconds, long ExpiresAtUnixSeconds, string Jwe);

public sealed record TunnelOpenContent(string Route, byte[] ClientToServerKey, byte[] ServerToClientKey, byte[] ReplyKey);

public sealed record TunnelAcceptEnvelope(string Profile, string RequestId, string RequestDigest, string Jwe);

public sealed record TunnelAcceptContent(string Route, string SessionId);

/// <summary>Подписанное и зашифрованное открытие TCP-туннеля BlockPost.</summary>
public sealed class TunnelProtocol(CompactJose jose)
{
    public const string Profile = "blockpost-tcp-v1";
    public const string ClientRole = ExchangeProtocol.ClientRole;
    public const string GatewayRole = ExchangeProtocol.GatewayRole;

    internal const int KeyBytes = 32;
    internal const int IdentifierBytes = 16;
    private readonly CompactJose _jose = jose ?? throw new ArgumentNullException(nameof(jose));

    public static string CreateRequestId() => ExchangeProtocol.CreateRequestId();

    public static string CreateSessionId() => ExchangeProtocol.CreateRequestId();

    public static TunnelOpenContent CreateOpenContent(string route)
    {
        RequireRoute(route);
        var clientToServer = RandomNumberGenerator.GetBytes(KeyBytes);
        var serverToClient = new byte[KeyBytes];
        var reply = new byte[KeyBytes];
        do
        {
            RandomNumberGenerator.Fill(serverToClient);
        } while (CryptographicOperations.FixedTimeEquals(clientToServer, serverToClient));
        do
        {
            RandomNumberGenerator.Fill(reply);
        } while (CryptographicOperations.FixedTimeEquals(clientToServer, reply) ||
            CryptographicOperations.FixedTimeEquals(serverToClient, reply));
        return new(route, clientToServer, serverToClient, reply);
    }

    /// <summary>Возвращает непроверенный идентификатор ключа для поиска в реестре доверия.</summary>
    public string ReadSigner(string openJws) => _jose.ReadSigner(openJws);

    public string SealOpen(TunnelOpenContent content, string role, string requestId, long issuedAtUnixSeconds,
        long expiresAtUnixSeconds, ECDsa signer, string signerKeyId, RSA recipient, string recipientKeyId)
    {
        RequireOpenMetadata(role, requestId, issuedAtUnixSeconds, expiresAtUnixSeconds);
        RequireOpenContent(content);

        byte[] plaintext = CompactJose.Serialize(content);
        try
        {
            string jwe = _jose.SealRequest(plaintext, recipient, recipientKeyId);
            var envelope = new TunnelOpenEnvelope(Profile, role, recipientKeyId, requestId,
                issuedAtUnixSeconds, expiresAtUnixSeconds, jwe);
            return _jose.Sign(CompactJose.Serialize(envelope), signer, signerKeyId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>Проверяет подпись и метаданные. Допуск отправителя, маршрута и защита от повтора остаются у хоста.</summary>
    public TunnelOpenEnvelope VerifyOpen(string openJws, ECDsa signer, string signerKeyId,
        string expectedRecipientKeyId, long nowUnixSeconds, long maximumLifetimeSeconds, long allowedClockSkewSeconds)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(nowUnixSeconds);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumLifetimeSeconds);
        ArgumentOutOfRangeException.ThrowIfNegative(allowedClockSkewSeconds);
        var envelope = CompactJose.Deserialize<TunnelOpenEnvelope>(_jose.Verify(openJws, signer, signerKeyId));
        if (envelope.Profile != Profile || envelope.RecipientKeyId != expectedRecipientKeyId ||
            string.IsNullOrEmpty(envelope.Jwe))
            throw new CryptographicException("Профиль или получатель открытия не соответствует настройкам.");
        if (envelope.RecipientKeyId.Length != 43 || _jose.DecodeBase64Url(envelope.RecipientKeyId).Length != 32)
            throw new FormatException("Некорректный идентификатор ключа получателя.");

        RequireOpenMetadata(envelope.Role, envelope.RequestId, envelope.IssuedAtUnixSeconds, envelope.ExpiresAtUnixSeconds);
        if (envelope.ExpiresAtUnixSeconds <= nowUnixSeconds ||
            envelope.ExpiresAtUnixSeconds - envelope.IssuedAtUnixSeconds > maximumLifetimeSeconds ||
            (envelope.IssuedAtUnixSeconds > nowUnixSeconds &&
                envelope.IssuedAtUnixSeconds - nowUnixSeconds > allowedClockSkewSeconds))
            throw new CryptographicException("Запрос открытия находится вне допустимого окна времени.");
        return envelope;
    }

    /// <summary>Расшифровывает открытие после проверки подписи и допуска ключа.</summary>
    /// <remarks>Вызывающий код очищает возвращённые ключи после использования.</remarks>
    public TunnelOpenContent Open(TunnelOpenEnvelope envelope, RSA recipient)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        byte[] plaintext = _jose.OpenRequest(envelope.Jwe, recipient, envelope.RecipientKeyId);
        TunnelOpenContent? content = null;
        try
        {
            content = CompactJose.Deserialize<TunnelOpenContent>(plaintext);
            RequireOpenContent(content);
            return content;
        }
        catch
        {
            if (content?.ClientToServerKey is { } clientKey)
                CryptographicOperations.ZeroMemory(clientKey);
            if (content?.ServerToClientKey is { } serverKey)
                CryptographicOperations.ZeroMemory(serverKey);
            if (content?.ReplyKey is { } replyKey)
                CryptographicOperations.ZeroMemory(replyKey);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public string SealAccept(TunnelAcceptContent content, string requestId, string openJws, ReadOnlySpan<byte> replyKey,
        ECDsa signer, string signerKeyId)
    {
        ArgumentNullException.ThrowIfNull(content);
        RequireIdentifier(requestId);
        RequireIdentifier(content.SessionId);
        RequireRoute(content.Route);
        string digest = ExchangeProtocol.ComputeRequestDigest(openJws);
        byte[] plaintext = CompactJose.Serialize(content);
        try
        {
            string jwe = _jose.SealReply(plaintext, replyKey);
            return _jose.Sign(CompactJose.Serialize(new TunnelAcceptEnvelope(Profile, requestId, digest, jwe)),
                signer, signerKeyId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public TunnelAcceptContent OpenAccept(string acceptJws, string expectedRoute, string requestId, string openJws,
        ReadOnlySpan<byte> replyKey, ECDsa signer, string signerKeyId)
    {
        RequireIdentifier(requestId);
        RequireRoute(expectedRoute);
        var envelope = CompactJose.Deserialize<TunnelAcceptEnvelope>(_jose.Verify(acceptJws, signer, signerKeyId));
        if (envelope.Profile != Profile || envelope.RequestId != requestId || string.IsNullOrEmpty(envelope.Jwe) ||
            envelope.RequestDigest != ExchangeProtocol.ComputeRequestDigest(openJws))
            throw new CryptographicException("Подтверждение не соответствует запросу открытия.");

        byte[] plaintext = _jose.OpenReply(envelope.Jwe, replyKey);
        try
        {
            var content = CompactJose.Deserialize<TunnelAcceptContent>(plaintext);
            RequireIdentifier(content.SessionId);
            if (content.Route != expectedRoute)
                throw new CryptographicException("Подтверждён другой маршрут туннеля.");
            return content;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    internal static void RequireIdentifier(string id)
    {
        if (id is not { Length: IdentifierBytes * 2 } ||
            id.Any(character => character is not (>= '0' and <= '9' or >= 'a' and <= 'f')))
            throw new FormatException("Требуется идентификатор из 32 строчных шестнадцатеричных знаков.");
    }

    private static void RequireOpenMetadata(string role, string requestId, long issued, long expires)
    {
        if (role is not (ClientRole or GatewayRole))
            throw new CryptographicException("Неизвестная роль отправителя.");
        RequireIdentifier(requestId);
        if (issued < 0 || expires <= issued)
            throw new CryptographicException("Некорректное время действия запроса открытия.");
    }

    private static void RequireOpenContent(TunnelOpenContent content)
    {
        ArgumentNullException.ThrowIfNull(content);
        RequireRoute(content.Route);
        if (content.ClientToServerKey is not { Length: KeyBytes } clientKey ||
            content.ServerToClientKey is not { Length: KeyBytes } serverKey ||
            content.ReplyKey is not { Length: KeyBytes } replyKey ||
            CryptographicOperations.FixedTimeEquals(clientKey, serverKey) ||
            CryptographicOperations.FixedTimeEquals(clientKey, replyKey) ||
            CryptographicOperations.FixedTimeEquals(serverKey, replyKey))
            throw new CryptographicException("Туннелю требуются три разных ключа по 32 байта.");
    }

    public static void RequireRoute(string route)
    {
        if (string.IsNullOrWhiteSpace(route) || route.Any(character => char.IsControl(character) || char.IsWhiteSpace(character)))
            throw new FormatException("Требуется непустой идентификатор маршрута без пробельных и управляющих символов.");
    }
}
