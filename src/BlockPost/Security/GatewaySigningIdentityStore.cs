using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BlockPost.Security;

/// <summary>Хранит ключ подписи Gateway в зашифрованном сейфе SQLite.</summary>
public sealed class GatewaySigningIdentityStore(string databasePath, string sqliteLibraryPath, string keyFilePath,
    string scope)
{
    private const string P256Oid = "1.2.840.10045.3.1.7";
    private const int MaximumSigningRecordSize = 512;
    private const int MaximumLegacyBundleSize = 4096;
    private static ReadOnlySpan<byte> SigningRecordMagic => "BPGS\u0001"u8;
    private static ReadOnlySpan<byte> LegacyBundleMagic => "BPXK\u0001"u8;

    public ECDsa Load()
    {
        byte[] record = AeadSqliteVault.Read(databasePath, sqliteLibraryPath, keyFilePath, scope);
        try { return ImportSigningKey(ReadSigningKey(record)); }
        finally { CryptographicOperations.ZeroMemory(record); }
    }

    // Установщик вызывает этот метод под блокировкой подготовки. Готовая установка использует только Load.
    public ECDsa CreateOrLoad()
    {
        try { return Load(); }
        catch (FileNotFoundException) { }

        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Span<byte> record = stackalloc byte[MaximumSigningRecordSize];
        try
        {
            SigningRecordMagic.CopyTo(record);
            if (!signing.TryExportPkcs8PrivateKey(record[SigningRecordMagic.Length..], out int length))
                throw new CryptographicException("Закрытый ключ Gateway превышает предел размера записи.");

            AeadSqliteVault.WriteNew(databasePath, sqliteLibraryPath, keyFilePath, scope,
                record[..(SigningRecordMagic.Length + length)]);
        }
        finally { CryptographicOperations.ZeroMemory(record); }

        return Load();
    }

    private static ReadOnlySpan<byte> ReadSigningKey(ReadOnlySpan<byte> record)
    {
        if (record.Length <= MaximumSigningRecordSize && record.StartsWith(SigningRecordMagic))
            return record[SigningRecordMagic.Length..];

        // BPXK v1 хранит длину PKCS#8 P-256 перед ключом. Читаем эту часть прежней записи,
        // чтобы при обновлении сохранить отпечаток Gateway и оставить сейф пригодным для отката.
        int legacyHeaderSize = LegacyBundleMagic.Length + sizeof(ushort);
        if (record.Length > legacyHeaderSize && record.Length <= MaximumLegacyBundleSize &&
            record.StartsWith(LegacyBundleMagic))
        {
            int signingSize = BinaryPrimitives.ReadUInt16BigEndian(record[LegacyBundleMagic.Length..legacyHeaderSize]);
            if (signingSize > 0 && signingSize < record.Length - legacyHeaderSize)
                return record.Slice(legacyHeaderSize, signingSize);
        }

        throw new InvalidDataException("Неизвестный формат ключа подписи Gateway.");
    }

    private static ECDsa ImportSigningKey(ReadOnlySpan<byte> pkcs8)
    {
        var signing = ECDsa.Create();
        try
        {
            signing.ImportPkcs8PrivateKey(pkcs8, out int consumed);
            if (consumed != pkcs8.Length || signing.ExportParameters(includePrivateParameters: false).Curve.Oid.Value != P256Oid)
                throw new InvalidDataException("В сейфе требуется закрытый ключ Gateway P-256.");
            return signing;
        }
        catch
        {
            signing.Dispose();
            throw;
        }
    }
}
