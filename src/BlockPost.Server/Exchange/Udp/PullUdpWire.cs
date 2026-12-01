using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using kcp2k;

namespace BlockPost.Exchange;

internal static class PullUdpWire
{
    public const int DatagramBytes = 1200;
    public const int HeaderBytes = 37;
    public const int TagBytes = 16;
    public const int KcpMtu = DatagramBytes - HeaderBytes - TagBytes;
    public const int CookieBytes = 24;
    public const uint Conversation = 0x42504B31;
    private const long CookieBucketMilliseconds = 5_000;

    public enum Kind : byte { Hello = 1, Challenge, Open, Ready, Data }

    public readonly record struct Header(Kind Kind, Guid Transfer, ulong Epoch, ulong Sequence)
    {
        public string TransferId => Transfer.ToString("N");
    }

    public static bool TryReadHeader(byte[] buffer, int length, out Header header)
    {
        header = default;
        if (length is < HeaderBytes + TagBytes or > DatagramBytes ||
            !buffer.AsSpan(0, 4).SequenceEqual("BPK1"u8))
            return false;
        var kind = (Kind)buffer[4];
        ulong epoch = BinaryPrimitives.ReadUInt64BigEndian(buffer.AsSpan(21));
        ulong sequence = BinaryPrimitives.ReadUInt64BigEndian(buffer.AsSpan(29));
        int payload = length - HeaderBytes - TagBytes;
        if (epoch == 0 || (kind == Kind.Data
            ? sequence == 0 || payload < Kcp.OVERHEAD
            : kind is < Kind.Hello or > Kind.Ready || sequence != 0 || payload != CookieBytes))
            return false;
        // Big-endian Guid encoding preserves the bytes of the 32-character Pull ID.
        header = new Header(kind, new Guid(buffer.AsSpan(5, 16), bigEndian: true), epoch, sequence);
        return true;
    }

    public static byte[] Encode(Header header, ReadOnlySpan<byte> payload, ReadOnlySpan<byte> key)
    {
        var packet = new byte[HeaderBytes + payload.Length + TagBytes];
        "BPK1"u8.CopyTo(packet);
        packet[4] = (byte)header.Kind;
        header.Transfer.TryWriteBytes(packet.AsSpan(5, 16), bigEndian: true, out _);
        BinaryPrimitives.WriteUInt64BigEndian(packet.AsSpan(21), header.Epoch);
        BinaryPrimitives.WriteUInt64BigEndian(packet.AsSpan(29), header.Sequence);
        payload.CopyTo(packet.AsSpan(HeaderBytes));
        Span<byte> digest = stackalloc byte[32];
        HMACSHA256.HashData(key, packet.AsSpan(0, packet.Length - TagBytes), digest);
        digest[..TagBytes].CopyTo(packet.AsSpan(packet.Length - TagBytes));
        CryptographicOperations.ZeroMemory(digest);
        return packet;
    }

    public static bool Verify(byte[] buffer, int length, ReadOnlySpan<byte> key)
    {
        Span<byte> digest = stackalloc byte[32];
        HMACSHA256.HashData(key, buffer.AsSpan(0, length - TagBytes), digest);
        bool valid = CryptographicOperations.FixedTimeEquals(digest[..TagBytes], buffer.AsSpan(length - TagBytes, TagBytes));
        CryptographicOperations.ZeroMemory(digest);
        return valid;
    }

    public static byte[] CreateCookie(Header header, IPEndPoint endpoint, ReadOnlySpan<byte> key)
    {
        var cookie = new byte[CookieBytes];
        long bucket = Environment.TickCount64 / CookieBucketMilliseconds;
        BinaryPrimitives.WriteInt64BigEndian(cookie, bucket);
        CookieTag(header, endpoint, key, bucket, cookie.AsSpan(8));
        return cookie;
    }

    public static bool VerifyCookie(Header header, IPEndPoint endpoint, ReadOnlySpan<byte> key, ReadOnlySpan<byte> cookie)
    {
        long bucket = BinaryPrimitives.ReadInt64BigEndian(cookie);
        long current = Environment.TickCount64 / CookieBucketMilliseconds;
        if (bucket != current && bucket != current - 1)
            return false;
        Span<byte> expected = stackalloc byte[TagBytes];
        CookieTag(header, endpoint, key, bucket, expected);
        return CryptographicOperations.FixedTimeEquals(expected, cookie[8..]);
    }

    private static void CookieTag(Header header, IPEndPoint endpoint, ReadOnlySpan<byte> key, long bucket, Span<byte> tag)
    {
        Span<byte> input = stackalloc byte[59];
        header.Transfer.TryWriteBytes(input[..16], bigEndian: true, out _);
        BinaryPrimitives.WriteUInt64BigEndian(input[16..], header.Epoch);
        BinaryPrimitives.WriteInt64BigEndian(input[24..], bucket);
        BinaryPrimitives.WriteUInt16BigEndian(input[32..], (ushort)endpoint.Port);
        endpoint.Address.TryWriteBytes(input[43..], out int addressLength);
        input[34] = (byte)addressLength;
        BinaryPrimitives.WriteInt64BigEndian(input[35..], addressLength == 16 ? endpoint.Address.ScopeId : 0);
        Span<byte> digest = stackalloc byte[32];
        HMACSHA256.HashData(key, input[..(43 + addressLength)], digest);
        digest[..TagBytes].CopyTo(tag);
        CryptographicOperations.ZeroMemory(digest);
    }
}

internal sealed class PullUdpKeys : IDisposable
{
    public PullUdpKeys(Guid id, ReadOnlySpan<byte> secret)
    {
        if (secret.Length != 32)
            throw new ArgumentException("Некорректный ключ UDP BlockPost.", nameof(secret));
        Span<byte> salt = stackalloc byte[16];
        id.TryWriteBytes(salt, bigEndian: true, out _);
        HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, ToServer, salt, "BlockPost Pull KCP v1 client"u8);
        HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, ToClient, salt, "BlockPost Pull KCP v1 server"u8);
    }

    public byte[] ToServer { get; } = new byte[32];
    public byte[] ToClient { get; } = new byte[32];

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(ToServer);
        CryptographicOperations.ZeroMemory(ToClient);
    }
}
