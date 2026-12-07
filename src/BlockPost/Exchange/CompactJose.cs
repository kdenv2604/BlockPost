// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0
// Adapted for BlockPost from RuSar.TpmExchange Jose.cs and Wire.cs.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BlockPost.Exchange;

// Для BlockPost из исходных файлов удалены формат демо-данных и маршруты.
// Лицензия адаптированного кода: licenses/APACHE-2.0.txt.
// Jose.cs SHA-256 9B46ABC9EF29D85557AA38F105C72BE951DE3BDD3D714B0F45675F35FA955E7A
// Wire.cs SHA-256 D55EDAC0BDF0D931F8ED47521AE99D5B17404D8F92D96A4135D8DC68E9328509

/// <summary>Компактная подпись и шифрование без привязки к маршрутам и содержимому запросов.</summary>
public sealed class CompactJose
{
    private const string SignatureAlgorithm = "ES256";
#if !BLOCKPOST_GATEWAY_ONLY
    private const string RequestAlgorithm = "RSA-OAEP-256";
    private const int RsaKeyBytes = 384;
    private sealed record RequestHeader(string Alg, string Enc, string Kid);
#endif
    private const string ReplyAlgorithm = "dir";
    private const string EncryptionAlgorithm = "A256GCM";
    private const string P256Oid = "1.2.840.10045.3.1.7";
    private const int AesKeyBytes = 32;
    private const int IvBytes = 12;
    private const int TagBytes = 16;
    private const int SignatureBytes = 64;
    private const DSASignatureFormat SignatureFormat = DSASignatureFormat.IeeeP1363FixedFieldConcatenation;

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 8
    };

    private readonly int _maxEnvelopeLength;

    private sealed record SignatureHeader(string Alg, string Kid);
    private sealed record ReplyHeader(string Alg, string Enc);

    public CompactJose(int maxEnvelopeLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEnvelopeLength);
        _maxEnvelopeLength = maxEnvelopeLength;
    }

    public static byte[] Serialize<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, Json);

    public static T Deserialize<T>(ReadOnlySpan<byte> value) =>
        JsonSerializer.Deserialize<T>(value, Json) ?? throw new JsonException("Требуется объект профиля.");

    /// <summary>Возвращает непроверенный kid для поиска доверенного ключа. Подпись проверяется отдельно.</summary>
    public string ReadSigner(string jws) => ReadSignatureHeader(SplitEnvelope(jws, 3)[0]).Kid;

    public string Sign(ReadOnlySpan<byte> payload, ECDsa key, string kid)
    {
        RequireKeyId(kid);
        RequireSignatureKey(key);
        string header = EncodeBase64Url(Serialize(new SignatureHeader(SignatureAlgorithm, kid)));
        RequirePayloadLength(payload.Length, header.Length + EncodedLength(SignatureBytes) + 2);
        string input = header + "." + EncodeBase64Url(payload);
        byte[] signature = key.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, SignatureFormat);
        if (signature.Length != SignatureBytes)
            throw new CryptographicException("Недопустимый размер подписи ES256.");
        return input + "." + EncodeBase64Url(signature);
    }

    public byte[] Verify(string jws, ECDsa key, string expectedKid)
    {
        string[] parts = SplitEnvelope(jws, 3);
        SignatureHeader header = ReadSignatureHeader(parts[0]);
        RequireSignatureKey(key);
        if (header.Kid != expectedKid || parts[1].Length == 0 || parts[2].Length != EncodedLength(SignatureBytes))
            throw new CryptographicException("Заголовок или размер подписи не соответствует профилю.");
        byte[] signature = DecodeBase64Url(parts[2]);
        if (!key.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature,
                HashAlgorithmName.SHA256, SignatureFormat))
            throw new CryptographicException("Подпись не прошла проверку.");
        return DecodeBase64Url(parts[1]);
    }

#if !BLOCKPOST_GATEWAY_ONLY
    public string SealRequest(ReadOnlySpan<byte> payload, RSA recipient, string recipientKid)
    {
        RequireKeyId(recipientKid);
        RequireRecipientKey(recipient);
        string header = EncodeBase64Url(Serialize(new RequestHeader(RequestAlgorithm, EncryptionAlgorithm, recipientKid)));
        RequireEncryptionLength(payload.Length, header.Length, RsaKeyBytes);

        byte[] key = RandomNumberGenerator.GetBytes(AesKeyBytes);
        try
        {
            byte[] wrappedKey = recipient.Encrypt(key, RSAEncryptionPadding.OaepSHA256);
            return Encrypt(payload, header, wrappedKey, key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public byte[] OpenRequest(string jwe, RSA recipient, string expectedKid)
    {
        string[] parts = SplitEnvelope(jwe, 5);
        var header = Deserialize<RequestHeader>(DecodeBase64Url(parts[0]));
        RequireKeyId(header.Kid);
        RequireRecipientKey(recipient);
        if (header.Alg != RequestAlgorithm || header.Enc != EncryptionAlgorithm || header.Kid != expectedKid ||
            parts[1].Length != EncodedLength(RsaKeyBytes))
            throw new CryptographicException("Заголовок запроса не соответствует профилю.");
        RequireCiphertextParts(parts);

        byte[] key = recipient.Decrypt(DecodeBase64Url(parts[1]), RSAEncryptionPadding.OaepSHA256);
        try
        {
            return Decrypt(parts, key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

#endif
    public string SealReply(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> replyKey)
    {
        string header = EncodeBase64Url(Serialize(new ReplyHeader(ReplyAlgorithm, EncryptionAlgorithm)));
        RequireEncryptionLength(payload.Length, header.Length, 0);
        return Encrypt(payload, header, [], replyKey);
    }

    public byte[] OpenReply(string jwe, ReadOnlySpan<byte> replyKey)
    {
        string[] parts = SplitEnvelope(jwe, 5);
        var header = Deserialize<ReplyHeader>(DecodeBase64Url(parts[0]));
        if (header.Alg != ReplyAlgorithm || header.Enc != EncryptionAlgorithm || parts[1].Length != 0)
            throw new CryptographicException("Заголовок ответа не соответствует профилю.");
        RequireCiphertextParts(parts);
        return Decrypt(parts, replyKey);
    }

    public static string GetKeyId(ReadOnlySpan<byte> spki) => EncodeBase64Url(SHA256.HashData(spki));

    public static ECDsa ImportSignatureKey(ReadOnlySpan<byte> spki)
    {
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(spki, out int read);
            RequireSignatureKey(key);
            if (read != spki.Length || !key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki))
                throw new CryptographicException("Требуется канонический SPKI ECDSA P-256.");
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

#if !BLOCKPOST_GATEWAY_ONLY
    public static RSA ImportRecipientKey(ReadOnlySpan<byte> spki)
    {
        var key = RSA.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(spki, out int read);
            RequireRecipientKey(key);
            if (read != spki.Length || !key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki))
                throw new CryptographicException("Требуется канонический SPKI RSA-3072.");
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

#endif
    public static string EncodeBase64Url(ReadOnlySpan<byte> value) =>
        Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public byte[] DecodeBase64Url(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > _maxEnvelopeLength || value.Length % 4 == 1 || value.Any(c =>
                c is not (>= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '_')))
            throw new FormatException("Недопустимый base64url.");
        byte[] bytes = Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/') +
            new string('=', (4 - value.Length % 4) % 4));
        if (string.Equals(EncodeBase64Url(bytes), value, StringComparison.Ordinal))
            return bytes;
        CryptographicOperations.ZeroMemory(bytes);
        throw new FormatException("Неканонический base64url.");
    }

    private static string Encrypt(ReadOnlySpan<byte> payload, string header, ReadOnlySpan<byte> wrappedKey,
        ReadOnlySpan<byte> key)
    {
        RequireAesKey(key);
        Span<byte> iv = stackalloc byte[IvBytes];
        Span<byte> tag = stackalloc byte[TagBytes];
        RandomNumberGenerator.Fill(iv);
        var ciphertext = new byte[payload.Length];
        using var aes = new AesGcm(key, TagBytes);
        // AAD в Compact JWE — точное ASCII-представление закодированного заголовка.
        aes.Encrypt(iv, payload, ciphertext, tag, Encoding.ASCII.GetBytes(header));
        return string.Join('.', header, EncodeBase64Url(wrappedKey), EncodeBase64Url(iv),
            EncodeBase64Url(ciphertext), EncodeBase64Url(tag));
    }

    private byte[] Decrypt(string[] parts, ReadOnlySpan<byte> key)
    {
        RequireAesKey(key);
        byte[] iv = DecodeBase64Url(parts[2]);
        byte[] ciphertext = DecodeBase64Url(parts[3]);
        byte[] tag = DecodeBase64Url(parts[4]);
        var plaintext = new byte[ciphertext.Length];
        try
        {
            using var aes = new AesGcm(key, TagBytes);
            aes.Decrypt(iv, ciphertext, tag, plaintext, Encoding.ASCII.GetBytes(parts[0]));
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private SignatureHeader ReadSignatureHeader(string encoded)
    {
        var header = Deserialize<SignatureHeader>(DecodeBase64Url(encoded));
        if (header.Alg != SignatureAlgorithm)
            throw new CryptographicException("Разрешена только подпись ES256.");
        RequireKeyId(header.Kid);
        return header;
    }

    private void RequireKeyId(string kid)
    {
        ArgumentNullException.ThrowIfNull(kid);
        if (kid.Length != 43 || DecodeBase64Url(kid).Length != 32)
            throw new FormatException("Некорректный kid.");
    }

    private static void RequireSignatureKey(ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.KeySize != 256 || key.ExportParameters(includePrivateParameters: false).Curve.Oid.Value != P256Oid)
            throw new CryptographicException("Требуется ключ ES256 на кривой P-256.");
    }

#if !BLOCKPOST_GATEWAY_ONLY
    private static void RequireRecipientKey(RSA key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.KeySize != RsaKeyBytes * 8)
            throw new CryptographicException("Требуется RSA-3072.");
    }

#endif
    private static void RequireAesKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != AesKeyBytes)
            throw new CryptographicException("Неверная длина ключа AES-GCM.");
    }

    private static void RequireCiphertextParts(string[] parts)
    {
        if (parts[2].Length != EncodedLength(IvBytes) || parts[3].Length == 0 ||
            parts[4].Length != EncodedLength(TagBytes))
            throw new CryptographicException("Некорректные размеры частей JWE.");
    }

    private string[] SplitEnvelope(string value, int count)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length == 0 || value.Length > _maxEnvelopeLength)
            throw new FormatException("Недопустимый размер конверта.");
        string[] parts = value.Split('.', count + 1);
        if (parts.Length != count)
            throw new FormatException("Неверное число частей JOSE Compact.");
        return parts;
    }

    private void RequireEncryptionLength(int payloadLength, int headerLength, int wrappedKeyLength) =>
        RequirePayloadLength(payloadLength, headerLength + EncodedLength(wrappedKeyLength) +
            EncodedLength(IvBytes) + EncodedLength(TagBytes) + 4);

    private void RequirePayloadLength(int payloadLength, long overhead)
    {
        if (payloadLength == 0 || EncodedLength(payloadLength) + overhead > _maxEnvelopeLength)
            throw new FormatException("Недопустимый размер конверта.");
    }

    private static long EncodedLength(int bytes) => (bytes * 4L + 2) / 3;
}
