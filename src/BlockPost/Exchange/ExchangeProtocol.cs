using System.Security.Cryptography;
using System.Text;

namespace BlockPost.Exchange;

public sealed record ExchangeHeader(string Name, string Value);

public sealed record RequestEnvelope(string Profile, string Role, string RecipientKeyId, string RequestId,
    long IssuedAtUnixSeconds, long ExpiresAtUnixSeconds, string Jwe);

public sealed record RequestContent(string Origin, string Target, string Method, ExchangeHeader[] Headers,
    byte[] Body, byte[] ReplyKey);

public sealed record ReplyEnvelope(string Profile, string RequestId, string RequestDigest, string Jwe);

public sealed record ReplyContent(int StatusCode, ExchangeHeader[] Headers, byte[] Body);

/// <summary>Криптографический контракт BlockPost v1 для клиента и шлюза.</summary>
public sealed class ExchangeProtocol(CompactJose jose)
{
    public const string Profile = "blockpost-v1";
    public const string ClientRole = PeerRoleNames.Client;
    public const string GatewayRole = PeerRoleNames.Gateway;

    private const int RequestIdBytes = 16;
    private const int ReplyKeyBytes = 32;
    private readonly CompactJose _jose = jose ?? throw new ArgumentNullException(nameof(jose));
    private readonly string _profile = Profile;

    internal ExchangeProtocol(CompactJose jose, string profile) : this(jose) => _profile = profile;

    public static string CreateRequestId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(RequestIdBytes));

    public static byte[] CreateReplyKey() => RandomNumberGenerator.GetBytes(ReplyKeyBytes);

    /// <summary>Возвращает непроверенный идентификатор ключа для поиска в реестре доверия.</summary>
    public string ReadSigner(string compactJws) => _jose.ReadSigner(compactJws);

    public string SealRequest(RequestContent content, string role, string requestId, long issuedAtUnixSeconds,
        long expiresAtUnixSeconds, ECDsa signer, string signerKeyId, RSA recipient, string recipientKeyId)
    {
        RequireRequestMetadata(role, requestId, issuedAtUnixSeconds, expiresAtUnixSeconds);
        RequireRequestContent(content);

        byte[] plaintext = CompactJose.Serialize(content);
        try
        {
            string jwe = _jose.SealRequest(plaintext, recipient, recipientKeyId);
            var envelope = new RequestEnvelope(_profile, role, recipientKeyId, requestId,
                issuedAtUnixSeconds, expiresAtUnixSeconds, jwe);
            return _jose.Sign(CompactJose.Serialize(envelope), signer, signerKeyId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>Проверяет подпись и метаданные до расшифрования. Допуск роли и защита от повтора проверяются вызывающим кодом.</summary>
    public RequestEnvelope VerifyRequest(string requestJws, ECDsa signer, string signerKeyId,
        string expectedRecipientKeyId, long nowUnixSeconds, long maximumLifetimeSeconds, long allowedClockSkewSeconds)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(nowUnixSeconds);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumLifetimeSeconds);
        ArgumentOutOfRangeException.ThrowIfNegative(allowedClockSkewSeconds);

        var request = CompactJose.Deserialize<RequestEnvelope>(_jose.Verify(requestJws, signer, signerKeyId));
        if (request.Profile != _profile || request.RecipientKeyId != expectedRecipientKeyId || string.IsNullOrEmpty(request.Jwe))
            throw new CryptographicException("Профиль или получатель запроса не соответствует настройкам.");
        RequireRecipientKeyId(request.RecipientKeyId);
        RequireRequestMetadata(request.Role, request.RequestId, request.IssuedAtUnixSeconds, request.ExpiresAtUnixSeconds);

        if (request.ExpiresAtUnixSeconds <= nowUnixSeconds ||
            request.ExpiresAtUnixSeconds - request.IssuedAtUnixSeconds > maximumLifetimeSeconds ||
            (request.IssuedAtUnixSeconds > nowUnixSeconds && request.IssuedAtUnixSeconds - nowUnixSeconds > allowedClockSkewSeconds))
            throw new CryptographicException("Запрос находится вне допустимого окна времени.");
        return request;
    }

    /// <summary>Открывает конверт после проверки подписи, допуска отправителя и защиты от повтора.</summary>
    public RequestContent OpenRequest(RequestEnvelope request, RSA recipient)
    {
        ArgumentNullException.ThrowIfNull(request);
        byte[] plaintext = _jose.OpenRequest(request.Jwe, recipient, request.RecipientKeyId);
        RequestContent? content = null;
        try
        {
            content = CompactJose.Deserialize<RequestContent>(plaintext);
            RequireRequestContent(content);
            return content;
        }
        catch
        {
            if (content?.ReplyKey is { } replyKey)
                CryptographicOperations.ZeroMemory(replyKey);
            if (content?.Body is { } body)
                CryptographicOperations.ZeroMemory(body);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public string SealReply(ReplyContent content, string requestId, string requestJws, ReadOnlySpan<byte> replyKey,
        ECDsa signer, string signerKeyId)
    {
        RequireRequestId(requestId);
        RequireReplyContent(content);
        string requestDigest = ComputeRequestDigest(requestJws);

        byte[] plaintext = CompactJose.Serialize(content);
        try
        {
            string jwe = _jose.SealReply(plaintext, replyKey);
            var envelope = new ReplyEnvelope(_profile, requestId, requestDigest, jwe);
            return _jose.Sign(CompactJose.Serialize(envelope), signer, signerKeyId);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public ReplyContent OpenReply(string replyJws, string requestId, string requestJws, ReadOnlySpan<byte> replyKey,
        ECDsa signer, string signerKeyId)
    {
        RequireRequestId(requestId);
        var reply = CompactJose.Deserialize<ReplyEnvelope>(_jose.Verify(replyJws, signer, signerKeyId));
        if (reply.Profile != _profile || reply.RequestId != requestId || string.IsNullOrEmpty(reply.Jwe) ||
            reply.RequestDigest != ComputeRequestDigest(requestJws))
            throw new CryptographicException("Ответ не соответствует исходному запросу.");

        byte[] plaintext = _jose.OpenReply(reply.Jwe, replyKey);
        ReplyContent? content = null;
        try
        {
            content = CompactJose.Deserialize<ReplyContent>(plaintext);
            RequireReplyContent(content);
            return content;
        }
        catch
        {
            if (content?.Body is { } body)
                CryptographicOperations.ZeroMemory(body);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public static string ComputeRequestDigest(string compactJws)
    {
        ArgumentNullException.ThrowIfNull(compactJws);
        if (compactJws.Length == 0 || compactJws.Any(character =>
                !char.IsAsciiLetterOrDigit(character) && character is not ('-' or '_' or '.')))
            throw new FormatException("Хеш запроса вычисляется по точной ASCII-записи JWS Compact.");
        return CompactJose.EncodeBase64Url(SHA256.HashData(Encoding.ASCII.GetBytes(compactJws)));
    }

    private void RequireRecipientKeyId(string keyId)
    {
        if (keyId.Length != 43 || _jose.DecodeBase64Url(keyId).Length != 32)
            throw new FormatException("Некорректный идентификатор ключа получателя.");
    }

    private static void RequireRequestMetadata(string role, string requestId, long issued, long expires)
    {
        if (role is not (ClientRole or GatewayRole))
            throw new CryptographicException("Неизвестная роль отправителя.");
        RequireRequestId(requestId);
        if (issued < 0 || expires <= issued)
            throw new CryptographicException("Некорректное время действия запроса.");
    }

    private static void RequireRequestId(string requestId)
    {
        if (requestId is not { Length: RequestIdBytes * 2 } ||
            requestId.Any(character => character is not (>= '0' and <= '9' or >= 'a' and <= 'f')))
            throw new FormatException("Требуется идентификатор запроса из 32 строчных шестнадцатеричных знаков.");
    }

    private static void RequireRequestContent(RequestContent content)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (!Uri.TryCreate(content.Origin, UriKind.Absolute, out var origin) ||
            (origin.Scheme != Uri.UriSchemeHttp && origin.Scheme != Uri.UriSchemeHttps) ||
            origin.Host.Length == 0 || origin.UserInfo.Length != 0 ||
            !string.Equals(content.Origin, origin.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal))
            throw new FormatException("Требуется HTTP(S) origin без учётных данных, пути и параметров.");

        if (!IsOriginFormTarget(content.Target))
            throw new FormatException("Требуется корректный путь запроса в форме origin-form.");
        if (!IsHttpToken(content.Method) || content.Body is null || content.ReplyKey is not { Length: ReplyKeyBytes })
            throw new FormatException("Некорректный метод, тело или ключ ответа запроса.");
        RequireHeaders(content.Headers);
    }

    private static void RequireReplyContent(ReplyContent content)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (content.StatusCode is < 100 or > 599 || content.Body is null)
            throw new FormatException("Некорректный HTTP-статус или тело ответа.");
        RequireHeaders(content.Headers);
    }

    public static bool IsOriginFormTarget(string? target)
    {
        if (string.IsNullOrEmpty(target) || target[0] != '/' ||
            target.StartsWith("//", StringComparison.Ordinal) ||
            target.StartsWith("/%2f", StringComparison.OrdinalIgnoreCase) ||
            target.StartsWith("/%5c", StringComparison.OrdinalIgnoreCase))
            return false;

        // Проверяем исходный путь и query без нормализации экранирования.
        for (int i = 0; i < target.Length; i++)
        {
            if (target[i] is < '!' or > '~' or '#' or '\\')
                return false;
            if (target[i] != '%')
                continue;
            if (i + 2 >= target.Length || !char.IsAsciiHexDigit(target[i + 1]) || !char.IsAsciiHexDigit(target[i + 2]))
                return false;
            i += 2;
        }
        return true;
    }

    private static void RequireHeaders(ExchangeHeader[] headers)
    {
        if (headers is null)
            throw new FormatException("Требуется список заголовков HTTP.");
        foreach (var header in headers)
        {
            if (header is null || !IsHttpToken(header.Name) || header.Value is null ||
                header.Value.Any(character => character != '\t' && (character < ' ' || character == '\u007f')))
                throw new FormatException("Некорректный HTTP-заголовок.");
        }
    }

    private static bool IsHttpToken(string value) => !string.IsNullOrEmpty(value) && value.All(character =>
        char.IsAsciiLetterOrDigit(character) || character is
            '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^' or '_' or '\u0060' or '|' or '~');
}
