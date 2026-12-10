using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BlockPost.Security;

public sealed class GatewayRotationRoot : IDisposable
{
    private const string AlgorithmOid = "2.16.840.1.101.3.4.3.30";
    private const int PublicKeySize = 64;
    private const int PrivateKeySize = 128;
    private const int PrivateDerSize = 150;
    private byte[]? _der;

    private GatewayRotationRoot(byte[] der, ReadOnlySpan<byte> publicKey)
    {
        _der = der;
        var identity = new byte[GatewayRotationProof.RootIdentitySize];
        GatewayRotationProof.RootMagic.CopyTo(identity);
        publicKey.CopyTo(identity.AsSpan(GatewayRotationProof.RootMagic.Length));
        RootIdentity = identity;
    }

    public ReadOnlyMemory<byte> RootIdentity { get; }
    public int DerLength => GetDer().Length;
    internal ReadOnlySpan<byte> Der => GetDer();

    internal static GatewayRotationRoot Open(byte[] der)
    {
        try
        {
            if (der.Length != PrivateDerSize)
                throw new InvalidDataException("Недопустимый размер закрытого корня Gateway.");
            var raw = GatewayPqIdentity.ReadPkcs8PrivateKey(der, AlgorithmOid, null);
            if (raw.Length != PrivateKeySize)
                throw new InvalidDataException("Для корня Gateway требуется закрытый ключ SLH-DSA-SHAKE-256s.");
            // PK.seed и PK.root составляют последние две части закрытого
            // ключа FIPS 205. Они же образуют открытый ключ внутри BPR1.
            return new GatewayRotationRoot(der, raw.Span[^PublicKeySize..]);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(der);
            throw;
        }
    }

    // В stdin помощника передаётся только DER. Заголовок и длину пишет вызывающий код.
    public ValueTask WriteToAsync(Stream destination, CancellationToken token) =>
        destination.WriteAsync(GetDer(), token);

    private byte[] GetDer() => _der ?? throw new ObjectDisposedException(nameof(GatewayRotationRoot));

    public void Dispose()
    {
        if (_der is not { } der)
            return;
        _der = null;
        CryptographicOperations.ZeroMemory(der);
    }
}

internal static class GatewayRotationProof
{
    internal const int RootIdentitySize = 68;
    private const int BindingSize = 2810;
    private const int SignatureSize = 29792;
    internal const int Size = RootIdentitySize + BindingSize + SignatureSize;
    private const int FingerprintOffset = 4;
    private const int SerialOffset = FingerprintOffset + SHA384.HashSizeInBytes;
    private const int ExpiryOffset = SerialOffset + sizeof(ulong);
    private const int Bpi4Offset = ExpiryOffset + sizeof(ulong);
    private const int MlDsaSpkiSize = 2614;
    private const int P384SpkiSize = 120;
    private const int MlDsaLengthOffset = 4;
    private const int P384LengthOffset = MlDsaLengthOffset + sizeof(ushort) + MlDsaSpkiSize;

    internal readonly record struct Claims(ulong Generation, ulong NotAfterUnixSeconds);

    internal static ReadOnlySpan<byte> RootMagic => "BPR1"u8;

    internal static ReadOnlySpan<byte> PublicIdentity(ReadOnlySpan<byte> proof) =>
        proof.Slice(RootIdentitySize + Bpi4Offset, BindingSize - Bpi4Offset);

    internal static Claims Read(ReadOnlySpan<byte> proof, ReadOnlySpan<byte> p384Point)
    {
        if (proof.Length != Size || !proof.StartsWith(RootMagic) || !proof[RootIdentitySize..].StartsWith("BPB1"u8))
            throw new InvalidDataException("Недопустимый формат доказательства ротации Gateway.");

        var rootIdentity = proof[..RootIdentitySize];
        var binding = proof.Slice(RootIdentitySize, BindingSize);
        Span<byte> fingerprint = stackalloc byte[SHA384.HashSizeInBytes];
        SHA384.HashData(rootIdentity, fingerprint);
        if (!binding.Slice(FingerprintOffset, fingerprint.Length).SequenceEqual(fingerprint))
            throw new InvalidDataException("Доказательство ротации Gateway содержит отпечаток другого корня.");

        ulong serial = BinaryPrimitives.ReadUInt64BigEndian(binding[SerialOffset..]);
        ulong expiry = BinaryPrimitives.ReadUInt64BigEndian(binding[ExpiryOffset..]);
        if (serial == 0 || expiry == 0 || expiry > long.MaxValue)
            throw new InvalidDataException("Недопустимый номер или срок привязки Gateway.");

        var identity = PublicIdentity(proof);
        // Полную проверку идентичности и подписи выполняет нативный помощник.
        // Здесь проверяем формат и точку P-384 из той же приватной записи.
        if (!identity.StartsWith("BPI4"u8) ||
            BinaryPrimitives.ReadUInt16BigEndian(identity[MlDsaLengthOffset..]) != MlDsaSpkiSize ||
            BinaryPrimitives.ReadUInt16BigEndian(identity[P384LengthOffset..]) != P384SpkiSize ||
            !identity[^p384Point.Length..].SequenceEqual(p384Point))
            throw new InvalidDataException("Открытая привязка не соответствует закрытым ключам Gateway.");

        return new Claims(serial, expiry);
    }
}
