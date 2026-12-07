using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BlockPost.Security;

/// <summary>Хранит оба закрытых ключа шлюза как одну запись зашифрованного сейфа.</summary>
public sealed class GatewayHybridIdentityStore(string databasePath, string sqliteLibraryPath, string keyFilePath,
    string scope)
{
    // У каждого файла сейфа одна запись. Новый формат не перезаписывает старый сейф при
    // переносе на гибридный профиль и не импортирует прежние ключи.
    private readonly string _identityPath = databasePath + ".hybrid-v2";

    public GatewayHybridIdentity Load() =>
        GatewayHybridIdentity.Open(AeadSqliteVault.Read(_identityPath, sqliteLibraryPath, keyFilePath, scope));

    // Вызывается под блокировкой подготовки. Готовая установка использует только Load.
    public GatewayHybridIdentity CreateOrLoad()
    {
        try { return Load(); }
        catch (FileNotFoundException) { }

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Span<byte> record = stackalloc byte[GatewayHybridIdentity.MaximumRecordSize];
        try
        {
            int length = GatewayHybridIdentity.Generate(ecdsa, record);
            AeadSqliteVault.WriteNew(_identityPath, sqliteLibraryPath, keyFilePath, scope, record[..length]);
        }
        finally { CryptographicOperations.ZeroMemory(record); }
        return Load();
    }
}

public sealed class GatewayHybridIdentity : IDisposable
{
    private const int SeedLength = 32;
    private const int MaximumKeySize = 512;
    private const int LengthBytes = sizeof(ushort);
    internal const int MaximumRecordSize = 5 + LengthBytes + MaximumKeySize + SeedLength;
    private static ReadOnlySpan<byte> RecordMagic => "BPGS\u0002"u8;
    private byte[]? _record;

    private GatewayHybridIdentity(byte[] record) => _record = record;

    internal static int Generate(ECDsa ecdsa, Span<byte> record)
    {
        RecordMagic.CopyTo(record);
        Span<byte> command = record[RecordMagic.Length..];
        if (!ecdsa.TryExportPkcs8PrivateKey(command.Slice(LengthBytes, MaximumKeySize), out int keyLength))
            throw new CryptographicException("Ключ ECDSA P-384 превышает предел размера записи Gateway.");
        BinaryPrimitives.WriteUInt16BigEndian(command, checked((ushort)keyLength));
        RandomNumberGenerator.Fill(command.Slice(LengthBytes + keyLength, SeedLength));
        return RecordMagic.Length + LengthBytes + keyLength + SeedLength;
    }

    internal static GatewayHybridIdentity Open(byte[] record)
    {
        try
        {
            if (record.Length > MaximumRecordSize || !record.AsSpan().StartsWith(RecordMagic) ||
                record.Length <= RecordMagic.Length + LengthBytes + SeedLength)
                throw new InvalidDataException("Требуется запись гибридной идентичности Gateway.");
            ReadOnlySpan<byte> command = record.AsSpan(RecordMagic.Length);
            int keyLength = BinaryPrimitives.ReadUInt16BigEndian(command);
            if (command.Length != LengthBytes + keyLength + SeedLength)
                throw new InvalidDataException("Повреждена запись гибридной идентичности Gateway.");

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportPkcs8PrivateKey(command.Slice(LengthBytes, keyLength), out int consumed);
            if (consumed != keyLength || ecdsa.ExportParameters(false).Curve.Oid.Value != "1.3.132.0.34")
                throw new InvalidDataException("В сейфе требуется закрытый ключ Gateway ECDSA P-384.");
            return new GatewayHybridIdentity(record);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(record);
            throw;
        }
    }

    // Закрытые ключи идут только по унаследованному stdin дочернего процесса.
    public ValueTask WriteToAsync(Stream destination, CancellationToken token)
    {
        byte[] record = _record ?? throw new ObjectDisposedException(nameof(GatewayHybridIdentity));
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
