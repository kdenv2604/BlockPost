using System.Buffers.Binary;
using System.Security.Cryptography;

internal static class GatewayPeerIdentity
{
    private const int HeaderSize = 6;
    private const int MlDsa65PublicKeySize = 1952;
    private const int MaximumEcdsaSize = 192;
    internal const int MaximumSize = HeaderSize + MaximumEcdsaSize + MlDsa65PublicKeySize;

    internal static byte[] Parse(string encoded)
    {
        if (encoded is not { Length: > 0 } || encoded.Length > (MaximumSize + 2) / 3 * 4)
            throw new CryptographicException("Требуется открытая пара ECDSA P-384 и ML-DSA-65.");
        byte[] identity = Convert.FromBase64String(encoded);
        if (!string.Equals(encoded, Convert.ToBase64String(identity), StringComparison.Ordinal))
            throw new CryptographicException("Открытые ключи должны быть в каноническом Base64.");
        Validate(identity);
        return identity;
    }

    internal static void Validate(ReadOnlySpan<byte> identity)
    {
        if (identity.Length <= HeaderSize + MlDsa65PublicKeySize || !identity.StartsWith("BPI2"u8))
            throw new CryptographicException("Недопустимый формат пары открытых ключей Gateway.");
        int size = BinaryPrimitives.ReadUInt16BigEndian(identity[4..]);
        if (size > MaximumEcdsaSize || identity.Length != HeaderSize + size + MlDsa65PublicKeySize)
            throw new CryptographicException("Неверный размер пары открытых ключей Gateway.");

        var spki = identity.Slice(HeaderSize, size);
        using var signer = ECDsa.Create();
        signer.ImportSubjectPublicKeyInfo(spki, out int consumed);
        if (consumed != size || signer.ExportParameters(false).Curve.Oid.Value != "1.3.132.0.34" ||
            !spki.SequenceEqual(signer.ExportSubjectPublicKeyInfo()))
            throw new CryptographicException("Требуется канонический открытый ключ ECDSA P-384.");
    }
}
