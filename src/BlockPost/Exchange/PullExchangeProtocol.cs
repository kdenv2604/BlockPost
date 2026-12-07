using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace BlockPost.Exchange;

public sealed record PullRequest(string Origin, string Target, string Method, ExchangeHeader[] Headers);
public sealed record PullCommand(string Operation, long Part = -1)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PartSha256 { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? Offset { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? SliceLength { get; init; }
}
public sealed record PullReply(int StatusCode, ExchangeHeader[] Headers, PullManifest Manifest);
public sealed record PullProgress(long NextPart, PullReply? Reply = null, int Error = 0)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool Processing { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? IntegrityNotice { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? NextOffset { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? UploadWindow { get; init; }
}
public sealed record PullStart(byte[] Secret, long NextPart, PullReply? Reply = null, int Error = 0)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? UdpPort { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? IntegrityNotice { get; init; }
}

public static class PullExchangeProtocol
{
    // Новый профиль различим до вызова приложения: разный размер части
    // меняет номера и границы кадров, даже если манифест выглядит одинаково.
    public const string Profile = "blockpost-pull-v5";
    public const string OfferMediaType = "application/vnd.blockpost.pull.v5+jose";
    public const string FrameMediaType = "application/vnd.blockpost.pull.v5";
    public const string StorePart = "part";
    public const string PartStatus = "part-status";
    public const string UploadWindow = "upload-window";
    public const string UploadHttpWindow = "upload-http-window";
    public const int UploadWindowSize = 2;
    public const string StoreSlice = "store-slice";
    public const string FetchSlice = "fetch-slice";
    public const string Status = "status";
    public const string FetchPart = "fetch";
    public const string Complete = "complete";
    public const string AbortIntegrity = "abort-integrity";
    public const string RequestIntegrityFailed = "request-integrity-failed";
    public const string ResponseIntegrityFailed = "response-integrity-failed";
    public const int MaximumIntegrityNoticeBytes = 1024;
    // Части можно укрупнять, сохраняя малый HTTP-фрагмент для слабой линии.
    public const int MaximumHttpSliceBytes = 32 * 1024;
    public const int MetadataBytes = 32768;
    public const int FrameBytes = MetadataBytes + PullSpool.PartBytes + 4 + 16 + 12 + 16;
    public const int RequiredEnvelopeBytes = PullBodyLimits.RequiredEnvelopeBytes;
    public static readonly TimeSpan ProcessingDeadline = TimeSpan.FromMinutes(1);
    public static readonly TimeSpan ProcessingPollInterval = TimeSpan.FromSeconds(5);
    private const int IdBytes = 16;
    private const int NonceBytes = 12;
    private const int TagBytes = 16;
    private static readonly CompactJose IntegrityJose = new(MaximumIntegrityNoticeBytes);
    private sealed record IntegrityEvent(string Profile, string TransferId, string Kind, string RecipientKeyId);

    public static ExchangeProtocol CreateControlProtocol(int maximumEnvelopeBytes) =>
        new(new CompactJose(maximumEnvelopeBytes), Profile);

    public static void RequireIdentifier(string id) => TunnelProtocol.RequireIdentifier(id);

    public static string SignIntegrityNotice(string transferId, string kind, ECDsa signer, string recipientSigningKeyId)
    {
        RequireIdentifier(transferId);
        if (kind is not (RequestIntegrityFailed or ResponseIntegrityFailed))
            throw new ArgumentOutOfRangeException(nameof(kind));
        var notice = new IntegrityEvent(Profile, transferId, kind, recipientSigningKeyId);
        return IntegrityJose.Sign(CompactJose.Serialize(notice), signer,
            CompactJose.GetKeyId(signer.ExportSubjectPublicKeyInfo()));
    }

    public static void VerifyIntegrityNotice(string signedNotice, string transferId, string expectedKind, ECDsa signer,
        string recipientSigningKeyId)
    {
        RequireIdentifier(transferId);
        byte[] payload = IntegrityJose.Verify(signedNotice, signer, CompactJose.GetKeyId(signer.ExportSubjectPublicKeyInfo()));
        var notice = CompactJose.Deserialize<IntegrityEvent>(payload);
        if (notice.Profile != Profile || notice.TransferId != transferId || notice.Kind != expectedKind ||
            notice.RecipientKeyId != recipientSigningKeyId)
            throw new CryptographicException("Уведомление относится к другой передаче или направлению BlockPost.");
    }

    public static byte[] Pack<T>(T metadata, ReadOnlySpan<byte> bytes = default)
    {
        var json = CompactJose.Serialize(metadata);
        try
        {
            if (json.Length > MetadataBytes || bytes.Length > PullSpool.PartBytes)
                throw new InvalidDataException("Превышен предел метаданных или части BlockPost.");
            var result = new byte[4 + json.Length + bytes.Length];
            BinaryPrimitives.WriteInt32BigEndian(result, json.Length);
            json.CopyTo(result, 4);
            bytes.CopyTo(result.AsSpan(4 + json.Length));
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(json); }
    }

    public static T Unpack<T>(ReadOnlySpan<byte> data, out byte[] bytes)
    {
        if (data.Length < 4)
            throw new InvalidDataException("Нет метаданных передачи BlockPost.");
        int length = BinaryPrimitives.ReadInt32BigEndian(data);
        if (length is <= 0 or > MetadataBytes || length > data.Length - 4 || data.Length - 4 - length > PullSpool.PartBytes)
            throw new InvalidDataException("Некорректная длина передачи BlockPost.");
        var metadata = CompactJose.Deserialize<T>(data.Slice(4, length));
        bytes = data[(4 + length)..].ToArray();
        return metadata;
    }

    public static string ReadTransferId(ReadOnlySpan<byte> frame)
    {
        if (frame.Length <= IdBytes + NonceBytes + TagBytes || frame.Length > FrameBytes)
            throw new CryptographicException("Недопустимый размер защищённого сообщения BlockPost.");
        return Convert.ToHexStringLower(frame[..IdBytes]);
    }

    public static ReadOnlySpan<byte> ReadNonce(ReadOnlySpan<byte> frame) => frame.Slice(IdBytes, NonceBytes);

    public static byte[] SealFrame(string id, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> requestNonce = default)
    {
        RequireIdentifier(id);
        if (plaintext.IsEmpty || plaintext.Length > FrameBytes - IdBytes - NonceBytes - TagBytes)
            throw new InvalidDataException("Недопустимый размер сообщения BlockPost.");
        var frame = new byte[IdBytes + NonceBytes + plaintext.Length + TagBytes];
        Convert.FromHexString(id).CopyTo(frame, 0);
        RandomNumberGenerator.Fill(frame.AsSpan(IdBytes, NonceBytes));
        Span<byte> aad = stackalloc byte[IdBytes + NonceBytes * 2];
        int aadLength = WriteAssociatedData(frame, requestNonce, aad);
        using var cipher = OpenCipher(frame, secret, requestNonce);
        cipher.Encrypt(ReadNonce(frame), plaintext, frame.AsSpan(IdBytes + NonceBytes, plaintext.Length),
            frame.AsSpan(frame.Length - TagBytes), aad[..aadLength]);
        return frame;
    }

    public static byte[] OpenFrame(string id, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> frame,
        ReadOnlySpan<byte> requestNonce = default)
    {
        if (ReadTransferId(frame) != id)
            throw new CryptographicException("Сообщение относится к другой передаче BlockPost.");
        var plaintext = new byte[frame.Length - IdBytes - NonceBytes - TagBytes];
        try
        {
            Span<byte> aad = stackalloc byte[IdBytes + NonceBytes * 2];
            int aadLength = WriteAssociatedData(frame, requestNonce, aad);
            using var cipher = OpenCipher(frame, secret, requestNonce);
            cipher.Decrypt(ReadNonce(frame), frame[(IdBytes + NonceBytes)..^TagBytes], frame[^TagBytes..],
                plaintext, aad[..aadLength]);
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private static int WriteAssociatedData(ReadOnlySpan<byte> frame, ReadOnlySpan<byte> requestNonce, Span<byte> destination)
    {
        if (requestNonce.Length is not (0 or NonceBytes))
            throw new CryptographicException("Некорректный контекст передачи BlockPost.");
        ReadOnlySpan<byte> header = frame[..(IdBytes + NonceBytes)];
        header.CopyTo(destination);
        requestNonce.CopyTo(destination[header.Length..]);
        return header.Length + requestNonce.Length;
    }

    private static AesGcm OpenCipher(ReadOnlySpan<byte> frame, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> requestNonce)
    {
        if (secret.Length != 32)
            throw new CryptographicException("Некорректный ключ передачи BlockPost.");
        Span<byte> key = stackalloc byte[32];
        try
        {
            // Ключи направлений разделены. Ответ привязан к nonce конкретного запроса,
            // а новый ответ на повтор команды получает собственный случайный nonce.
            // Профиль согласования размера части не меняет разведение ключей Pull.
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, key, frame[..IdBytes],
                requestNonce.IsEmpty ? "blockpost-pull-v2/command"u8 : "blockpost-pull-v2/reply"u8);
            return new AesGcm(key, TagBytes);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}
