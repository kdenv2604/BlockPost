using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BlockPost.Exchange;

public sealed record TunnelFrame(byte[] Payload, bool Final);

/// <summary>Шифрует или проверяет кадры одного направления одной сессии TCP-туннеля.</summary>
/// <remarks>Ключ AES-GCM выводится из ключевого материала открытия, идентификатора сессии и направления.</remarks>
public sealed class TunnelFrameCodec : IDisposable
{
    public const int MaximumPayloadBytes = 16 * 1024;
    public const int MaximumFrameBytes = HeaderBytes + MaximumPayloadBytes + TagBytes;

    private const byte Version = 1;
    private const int HeaderBytes = 11;
    private const int TagBytes = 16;
    private const int NonceBytes = 12;

    private enum Usage { None, Seal, Open }

    private readonly object _sync = new();
    private readonly AesGcm _cipher;
    private readonly byte[] _sessionId;
    private readonly byte _direction;
    private ulong _nextSequence;
    private Usage _usage;
    private bool _finished;
    private bool _disposed;

    public TunnelFrameCodec(ReadOnlySpan<byte> key, string sessionId, bool clientToServer)
    {
        if (key.Length != TunnelProtocol.KeyBytes)
            throw new CryptographicException("Требуется 32-байтовый ключ направления.");
        TunnelProtocol.RequireIdentifier(sessionId);
        _sessionId = Convert.FromHexString(sessionId);
        _direction = clientToServer ? (byte)1 : (byte)2;
        Span<byte> sessionKey = stackalloc byte[TunnelProtocol.KeyBytes];
        try
        {
            // Даже если клиент повторит ключевой материал в другом открытии,
            // подписанный ID новой сессии даст другой ключ для кадров.
            ReadOnlySpan<byte> purpose = clientToServer
                ? "blockpost-tcp-v1/frame/client-to-server"u8
                : "blockpost-tcp-v1/frame/server-to-client"u8;
            HKDF.DeriveKey(HashAlgorithmName.SHA256, key, sessionKey, _sessionId, purpose);
            _cipher = new AesGcm(sessionKey, TagBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sessionKey);
        }
    }

    public byte[] Seal(ReadOnlySpan<byte> payload, bool final)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(payload.Length, MaximumPayloadBytes);
        if (payload.IsEmpty && !final)
            throw new ArgumentException("Пустым может быть только завершающий кадр.", nameof(payload));

        lock (_sync)
        {
            RequireActive(Usage.Seal);
            RequireSequenceCapacity(final);
            var frame = new byte[HeaderBytes + payload.Length + TagBytes];
            Span<byte> header = frame.AsSpan(0, HeaderBytes);
            header[0] = Version;
            header[1] = _direction;
            BinaryPrimitives.WriteUInt64BigEndian(header[2..], _nextSequence);
            header[^1] = final ? (byte)1 : (byte)0;

            Span<byte> nonce = stackalloc byte[NonceBytes];
            Span<byte> associatedData = stackalloc byte[HeaderBytes + TunnelProtocol.IdentifierBytes];
            PrepareAuthentication(header, nonce, associatedData);
            try
            {
                _cipher.Encrypt(nonce, payload, frame.AsSpan(HeaderBytes, payload.Length),
                    frame.AsSpan(HeaderBytes + payload.Length, TagBytes), associatedData);
            }
            catch
            {
                // Если шифрование прервано, этот номер больше не используется для отправки.
                _finished = true;
                throw;
            }
            Advance(final);
            return frame;
        }
    }

    public TunnelFrame Open(ReadOnlySpan<byte> frame)
    {
        int payloadLength = frame.Length - HeaderBytes - TagBytes;
        if (payloadLength is < 0 or > MaximumPayloadBytes)
            throw new CryptographicException("Недопустимый размер кадра туннеля.");

        lock (_sync)
        {
            RequireActive(Usage.Open);
            ReadOnlySpan<byte> header = frame[..HeaderBytes];
            if (header[0] != Version || header[1] != _direction || header[^1] > 1 ||
                BinaryPrimitives.ReadUInt64BigEndian(header[2..]) != _nextSequence)
                throw new CryptographicException("Неверная версия, направление, флаги или порядок кадра.");
            bool final = header[^1] == 1;
            if (payloadLength == 0 && !final)
                throw new CryptographicException("Пустым может быть только завершающий кадр.");
            RequireSequenceCapacity(final);

            var payload = new byte[payloadLength];
            Span<byte> nonce = stackalloc byte[NonceBytes];
            Span<byte> associatedData = stackalloc byte[HeaderBytes + TunnelProtocol.IdentifierBytes];
            PrepareAuthentication(header, nonce, associatedData);
            try
            {
                _cipher.Decrypt(nonce, frame.Slice(HeaderBytes, payloadLength), frame[^TagBytes..],
                    payload, associatedData);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(payload);
                throw;
            }
            Advance(final);
            return new(payload, final);
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
            _cipher.Dispose();
        }
    }

    private void PrepareAuthentication(ReadOnlySpan<byte> header, Span<byte> nonce, Span<byte> associatedData)
    {
        // Под выведенным ключом направления один номер используется не более раза.
        // ID сессии входит в AAD вместе с заголовком.
        nonce.Clear();
        BinaryPrimitives.WriteUInt64BigEndian(nonce[4..], _nextSequence);
        header.CopyTo(associatedData);
        _sessionId.AsSpan().CopyTo(associatedData[HeaderBytes..]);
    }

    private void RequireActive(Usage usage)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_finished || (_usage != Usage.None && _usage != usage))
            throw new InvalidOperationException("Направление завершено или кодек уже используется для другой операции.");
        _usage = usage;
    }

    private void RequireSequenceCapacity(bool final)
    {
        if (_nextSequence == ulong.MaxValue && !final)
            throw new CryptographicException("Достигнут предел номеров кадров туннеля.");
    }

    private void Advance(bool final)
    {
        _finished = final;
        if (!final)
            _nextSequence++;
    }
}
