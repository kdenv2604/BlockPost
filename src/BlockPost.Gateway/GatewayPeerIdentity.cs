using System.Formats.Asn1;
using System.Security.Cryptography;
using BlockPost.Security;

internal static class GatewayPeerIdentity
{
    private static ReadOnlySpan<byte> Magic => "BPI3"u8;
    private const int PublicKeySize = 2592;
    internal const int MaximumSize = PublicKeySize + 32;

    internal static byte[] Parse(string encoded)
    {
        if (encoded is not { Length: > 0 } || encoded.Length > (MaximumSize + 2) / 3 * 4)
            throw new CryptographicException("Требуется открытый ключ ML-DSA-87.");
        byte[] identity = Convert.FromBase64String(encoded);
        if (!string.Equals(encoded, Convert.ToBase64String(identity), StringComparison.Ordinal))
            throw new CryptographicException("Открытый ключ должен быть в каноническом Base64.");
        Validate(identity);
        return identity;
    }

    internal static void Validate(ReadOnlyMemory<byte> identity)
    {
        if (identity.Length <= Magic.Length + PublicKeySize || identity.Length > MaximumSize ||
            !identity.Span.StartsWith(Magic))
            throw new CryptographicException("Недопустимый формат открытого ключа Gateway.");

        try
        {
            var encoded = new AsnReader(identity[Magic.Length..], AsnEncodingRules.DER);
            var spki = encoded.ReadSequence();
            var algorithm = spki.ReadSequence();
            if (algorithm.ReadObjectIdentifier() != GatewayPqIdentity.AlgorithmOid)
                throw new CryptographicException("Требуется открытый ключ ML-DSA-87.");
            algorithm.ThrowIfNotEmpty();
            if (!spki.TryReadPrimitiveBitString(out int unusedBits, out var publicKey) ||
                unusedBits != 0 || publicKey.Length != PublicKeySize)
                throw new CryptographicException("Неверный размер открытого ключа Gateway.");
            spki.ThrowIfNotEmpty();
            encoded.ThrowIfNotEmpty();
        }
        catch (AsnContentException error)
        {
            throw new CryptographicException("Открытый ключ Gateway должен быть в формате DER SPKI.", error);
        }
    }
}
