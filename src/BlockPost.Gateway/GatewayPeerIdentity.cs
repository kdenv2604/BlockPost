using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using BlockPost.Security;

internal static class GatewayPeerIdentity
{
    private static ReadOnlySpan<byte> Magic => "BPI4"u8;
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";
    private const string P384CurveOid = "1.3.132.0.34";
    private const int MlDsa87PublicKeySize = 2592;
    private const int P384PointSize = 1 + 2 * 48;
    // Канонический DER с указанными OID и размерами открытых ключей имеет фиксированные размеры.
    private const int MlDsa87SpkiSize = 2614;
    private const int P384SpkiSize = 120;
    private const int MagicSize = 4;
    private const int MlDsa87SpkiOffset = MagicSize + sizeof(ushort);
    private const int P384LengthOffset = MlDsa87SpkiOffset + MlDsa87SpkiSize;
    private const int P384SpkiOffset = P384LengthOffset + sizeof(ushort);
    internal const int MaximumSize = P384SpkiOffset + P384SpkiSize;

    internal static byte[] ParseReference(string encoded)
    {
        const int rootBase64Length = (GatewayRotationProof.RootIdentitySize + 2) / 3 * 4;
        if (encoded is not { Length: rootBase64Length })
            return Parse(encoded!);

        var root = new byte[GatewayRotationProof.RootIdentitySize];
        if (!Convert.TryFromBase64String(encoded, root, out int size) || size != root.Length ||
            !root.AsSpan().StartsWith(GatewayRotationProof.RootMagic) || Convert.ToBase64String(root) != encoded)
            throw new CryptographicException("Требуется открытая идентичность Gateway BPI4 или BPR1.");
        return root;
    }

    internal static byte[] Parse(string encoded)
    {
        if (encoded is not { Length: > 0 } || encoded.Length > (MaximumSize + 2) / 3 * 4)
            throw new CryptographicException("Требуется открытая идентичность Gateway BPI4.");
        byte[] identity;
        try { identity = Convert.FromBase64String(encoded); }
        catch (FormatException error)
        {
            throw new CryptographicException("Открытая идентичность Gateway должна быть в каноническом Base64.", error);
        }
        if (!string.Equals(encoded, Convert.ToBase64String(identity), StringComparison.Ordinal))
            throw new CryptographicException("Открытая идентичность Gateway должна быть в каноническом Base64.");
        Validate(identity);
        return identity;
    }

    internal static byte[] Create(ReadOnlySpan<byte> mlDsa87Spki, ReadOnlySpan<byte> p384Spki)
    {
        if (mlDsa87Spki.Length != MlDsa87SpkiSize || p384Spki.Length != P384SpkiSize)
            throw new CryptographicException("Недопустимый размер DER SPKI для идентичности Gateway BPI4.");

        var identity = new byte[MaximumSize];
        Magic.CopyTo(identity);
        BinaryPrimitives.WriteUInt16BigEndian(identity.AsSpan(MagicSize), MlDsa87SpkiSize);
        mlDsa87Spki.CopyTo(identity.AsSpan(MlDsa87SpkiOffset));
        BinaryPrimitives.WriteUInt16BigEndian(identity.AsSpan(P384LengthOffset), P384SpkiSize);
        p384Spki.CopyTo(identity.AsSpan(P384SpkiOffset));
        Validate(identity);
        return identity;
    }

    internal static void Validate(ReadOnlyMemory<byte> identity)
    {
        ReadOnlySpan<byte> bytes = identity.Span;
        if (bytes.StartsWith("BPI3"u8))
            throw new CryptographicException("Идентичность BPI3 устарела. Выполните `gateway init pq` на шлюзе, затем обновите у соседей его идентичность BPI4 и отпечаток SHA384.");
        if (bytes.Length != MaximumSize || !bytes.StartsWith(Magic) ||
            BinaryPrimitives.ReadUInt16BigEndian(bytes[MagicSize..]) != MlDsa87SpkiSize ||
            BinaryPrimitives.ReadUInt16BigEndian(bytes[P384LengthOffset..]) != P384SpkiSize)
            throw new CryptographicException("Недопустимый формат открытой идентичности Gateway BPI4.");

        try
        {
            ValidateSpki(identity.Slice(MlDsa87SpkiOffset, MlDsa87SpkiSize),
                GatewayPqIdentity.AlgorithmOid, MlDsa87PublicKeySize);
            ValidateSpki(identity.Slice(P384SpkiOffset, P384SpkiSize), EcPublicKeyOid, P384PointSize, P384CurveOid);
        }
        catch (AsnContentException error)
        {
            throw new CryptographicException("Открытые ключи Gateway BPI4 должны быть в каноническом DER SPKI.", error);
        }
    }

    internal static string GetFingerprint(ReadOnlyMemory<byte> identity)
    {
        if (identity.Length != GatewayRotationProof.RootIdentitySize ||
            !identity.Span.StartsWith(GatewayRotationProof.RootMagic))
            Validate(identity);
        return "SHA384:" + Convert.ToHexString(SHA384.HashData(identity.Span));
    }

    private static void ValidateSpki(ReadOnlyMemory<byte> bytes, string algorithmOid, int publicKeySize,
        string? namedCurveOid = null)
    {
        var encoded = new AsnReader(bytes, AsnEncodingRules.DER);
        var spki = encoded.ReadSequence();
        var algorithm = spki.ReadSequence();
        if (algorithm.ReadObjectIdentifier() != algorithmOid ||
            namedCurveOid is not null && algorithm.ReadObjectIdentifier() != namedCurveOid)
            throw new CryptographicException("В Gateway BPI4 требуются открытые ключи ML-DSA-87 и ECDSA P-384 в заданном порядке.");
        algorithm.ThrowIfNotEmpty();

        // Здесь проверяем кодирование. Владение ключом и корректность точки проверяет помощник OpenSSL.
        if (!spki.TryReadPrimitiveBitString(out int unusedBits, out var publicKey) ||
            unusedBits != 0 || publicKey.Length != publicKeySize ||
            namedCurveOid is not null && publicKey.Span[0] != 4)
            throw new CryptographicException("Недопустимое представление открытого ключа Gateway BPI4.");
        spki.ThrowIfNotEmpty();
        encoded.ThrowIfNotEmpty();
    }
}
