using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;

namespace BlockPost.Security;

public sealed class GatewayPqIdentityStore(string databasePath, string sqliteLibraryPath, string keyFilePath,
    string scope)
{
    private readonly string _identityPath = databasePath + ".pq-v3";

    public GatewayPqIdentity Load() =>
        GatewayPqIdentity.Open(AeadSqliteVault.Read(_identityPath, sqliteLibraryPath, keyFilePath, scope));

    // Подготовка держит блокировку до публикации сейфа. Рабочий шлюз только читает его.
    public async Task<GatewayPqIdentity> CreateOrLoadAsync(Func<CancellationToken, Task<byte[]>> generate,
        CancellationToken token)
    {
        try { return Load(); }
        catch (FileNotFoundException) { }

        byte[] key = await generate(token);
        try
        {
            using var identity = GatewayPqIdentity.Create(key);
            AeadSqliteVault.WriteNew(_identityPath, sqliteLibraryPath, keyFilePath, scope, identity.Record);
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        return Load();
    }
}

public sealed class GatewayPqIdentity : IDisposable
{
    public const int MaximumKeySize = 8192;
    public const string AlgorithmOid = "2.16.840.1.101.3.4.3.19";
    private const int LengthBytes = sizeof(ushort);
    private static ReadOnlySpan<byte> RecordMagic => "BPGS\u0003"u8;
    private byte[]? _record;

    private GatewayPqIdentity(byte[] record) => _record = record;

    internal ReadOnlySpan<byte> Record => _record ?? throw new ObjectDisposedException(nameof(GatewayPqIdentity));

    internal static GatewayPqIdentity Create(ReadOnlySpan<byte> key)
    {
        if (key.IsEmpty || key.Length > MaximumKeySize)
            throw new InvalidDataException("Недопустимый размер ключа Gateway.");
        var record = new byte[RecordMagic.Length + LengthBytes + key.Length];
        RecordMagic.CopyTo(record);
        Span<byte> command = record.AsSpan(RecordMagic.Length);
        BinaryPrimitives.WriteUInt16BigEndian(command, (ushort)key.Length);
        key.CopyTo(command[LengthBytes..]);
        return Open(record);
    }

    internal static GatewayPqIdentity Open(byte[] record)
    {
        try
        {
            int headerSize = RecordMagic.Length + LengthBytes;
            if (record.Length <= headerSize || record.Length > headerSize + MaximumKeySize ||
                !record.AsSpan().StartsWith(RecordMagic) ||
                BinaryPrimitives.ReadUInt16BigEndian(record.AsSpan(RecordMagic.Length)) != record.Length - headerSize)
                throw new InvalidDataException("Повреждена запись постквантового ключа Gateway.");

            // Проверяем тип ключа без зависимости от криптопровайдера ОС. Сам ключ разбирает Go.
            var encoded = new AsnReader(record.AsMemory(headerSize), AsnEncodingRules.DER);
            var key = encoded.ReadSequence();
            if (!key.TryReadInt32(out int version) || version != 0)
                throw new InvalidDataException("Недопустимая версия ключа Gateway.");
            var algorithm = key.ReadSequence();
            if (algorithm.ReadObjectIdentifier() != AlgorithmOid)
                throw new InvalidDataException("В сейфе требуется ключ Gateway ML-DSA-87.");
            algorithm.ThrowIfNotEmpty();
            if (!key.TryReadPrimitiveOctetString(out var secret) || secret.IsEmpty)
                throw new InvalidDataException("В сейфе отсутствует материал закрытого ключа Gateway.");
            key.ThrowIfNotEmpty();
            encoded.ThrowIfNotEmpty();
            return new GatewayPqIdentity(record);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(record);
            throw;
        }
    }

    // Закрытый ключ передаётся только по унаследованному stdin дочернего процесса.
    public ValueTask WriteToAsync(Stream destination, CancellationToken token)
    {
        byte[] record = _record ?? throw new ObjectDisposedException(nameof(GatewayPqIdentity));
        return destination.WriteAsync(record.AsMemory(RecordMagic.Length), token);
    }

    public void Dispose()
    {
        if (_record is { } record)
        {
            _record = null;
            CryptographicOperations.ZeroMemory(record);
        }
    }
}
