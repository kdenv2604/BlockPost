using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace BlockPost.Security;

public sealed class GatewayPqIdentityStore
{
    private readonly string _identityPath;
    private readonly string _rootPath;
    private readonly string _sqliteLibraryPath;
    private readonly string _keyFilePath;
    private readonly string _identityScope;
    private readonly string _rootScope;

    public GatewayPqIdentityStore(string databasePath, string sqliteLibraryPath, string keyFilePath,
        string scope, string direction)
    {
        ArgumentException.ThrowIfNullOrEmpty(databasePath);
        ArgumentException.ThrowIfNullOrEmpty(scope);
        if (direction is not ("incoming" or "outgoing"))
            throw new ArgumentException("Укажите направление ключей Gateway: incoming или outgoing.", nameof(direction));
        if (scope.Length > 128 || scope.Any(character =>
            !char.IsAsciiLetterOrDigit(character) && character is not ('.' or '-' or '_' or ':' or '/')))
            throw new ArgumentException("Недопустимый идентификатор области сейфа.", nameof(scope));

        Direction = direction;
        _identityPath = databasePath + ".pq-v4-" + direction;
        _rootPath = _identityPath + "-root";
        _sqliteLibraryPath = sqliteLibraryPath;
        _keyFilePath = keyFilePath;

        // Префикс связывает AAD с направлением и назначением. Хеш области
        // фиксированной длины оставляет каждую метку в лимите SQLite-сейфа.
        string installation = Convert.ToHexString(SHA384.HashData(Encoding.ASCII.GetBytes(scope)));
        _identityScope = $"pq-v4:{direction}:identity:{installation}";
        _rootScope = $"pq-v4:{direction}:root:{installation}";
    }

    internal string Direction { get; }

    public GatewayPqIdentity Load() =>
        GatewayPqIdentity.Open(AeadSqliteVault.Read(_identityPath, _sqliteLibraryPath, _keyFilePath, _identityScope));

    // Подготовка держит блокировку до публикации сейфа. Рабочий шлюз только читает его.
    public async Task<GatewayPqIdentity> CreateOrLoadAsync(Func<CancellationToken, Task<byte[]>> generate,
        CancellationToken token)
    {
        try { return Load(); }
        catch (FileNotFoundException) { }

        byte[] payload = await generate(token);
        try
        {
            using var identity = GatewayPqIdentity.Create(payload);
            AeadSqliteVault.WriteNew(_identityPath, _sqliteLibraryPath, _keyFilePath, _identityScope, identity.Record);
        }
        finally { CryptographicOperations.ZeroMemory(payload); }
        return Load();
    }

    public GatewayRotationRoot LoadRoot() =>
        GatewayRotationRoot.Open(AeadSqliteVault.Read(_rootPath, _sqliteLibraryPath, _keyFilePath, _rootScope));

    public async Task<GatewayRotationRoot> CreateOrLoadRootAsync(Func<CancellationToken, Task<byte[]>> generate,
        CancellationToken token)
    {
        try { return LoadRoot(); }
        catch (FileNotFoundException) { }

        using var root = GatewayRotationRoot.Open(await generate(token));
        try { AeadSqliteVault.WriteNew(_rootPath, _sqliteLibraryPath, _keyFilePath, _rootScope, root.Der); }
        catch (IOException)
        {
            // Два администратора могут готовить ротацию одновременно. В этом
            // случае используем единственный уже сохранённый корень.
            try { return LoadRoot(); }
            catch (FileNotFoundException) { }
            throw;
        }
        return LoadRoot();
    }

    public bool TryRotate(GatewayPqIdentity expected, GatewayRotationRoot root, ReadOnlySpan<byte> keyPayload,
        ReadOnlySpan<byte> preparedBpi4, ReadOnlySpan<byte> proof)
    {
        ArgumentNullException.ThrowIfNull(expected);
        ArgumentNullException.ThrowIfNull(root);
        using var storedRoot = LoadRoot();
        using var replacement = GatewayPqIdentity.CreateRooted(keyPayload, proof);
        ReadOnlySpan<byte> rootIdentity = storedRoot.RootIdentity.Span;
        if (!rootIdentity.SequenceEqual(root.RootIdentity.Span) ||
            !rootIdentity.SequenceEqual(replacement.BoundRootIdentity) ||
            expected.Generation != 0 && !rootIdentity.SequenceEqual(expected.BoundRootIdentity))
            throw new InvalidDataException("Корень привязки не совпадает с корнем установки Gateway.");
        if (!replacement.BoundPublicIdentity.SequenceEqual(preparedBpi4))
            throw new InvalidDataException("Привязка не соответствует подготовленной открытой идентичности Gateway.");
        if (expected.Generation == ulong.MaxValue || replacement.Generation != expected.Generation + 1)
            throw new InvalidDataException("Номер новой привязки Gateway должен следовать за текущим.");

        // CAS сверяет всю прежнюю запись. После проигранной гонки CLI должна
        // заново прочитать поколение и подписать привязку к следующему номеру.
        return AeadSqliteVault.TryReplace(_identityPath, _sqliteLibraryPath, _keyFilePath, _identityScope,
            expected.Record, replacement.Record);
    }
}

public sealed class GatewayPqIdentity : IDisposable
{
    public const int MaximumKeySize = 8192;
    public const string AlgorithmOid = "2.16.840.1.101.3.4.3.19";
    private const string EcPublicKeyOid = "1.2.840.10045.2.1";
    private const string Secp384r1Oid = "1.3.132.0.34";
    private const int MaximumComponentSize = 512;
    private const int LengthBytes = sizeof(ushort);
    private const int MinimumPayloadSize = 2 * (LengthBytes + 1);
    private const int MaximumPayloadSize = 2 * (LengthBytes + MaximumComponentSize);
    private const int MlDsaSeedSize = 32;
    private const int P384ScalarSize = 48;
    private const int P384PointSize = 1 + 2 * P384ScalarSize;
    private static ReadOnlySpan<byte> RecordMagic => "BPGS\u0004"u8;
    private static ReadOnlySpan<byte> RootedRecordMagic => "BPGR\u0004"u8;
    private byte[]? _record;
    private readonly int _payloadOffset;
    private readonly int _payloadLength;
    private readonly byte[]? _rootProof;

    private GatewayPqIdentity(byte[] record, int payloadOffset, int payloadLength, ReadOnlySpan<byte> proof,
        ulong generation, ulong notAfterUnixSeconds)
    {
        _record = record;
        _payloadOffset = payloadOffset;
        _payloadLength = payloadLength;
        // ReadOnlyMemory может раскрыть свой базовый массив. Публичное
        // доказательство хранится отдельно от закрытого материала.
        _rootProof = proof.IsEmpty ? null : proof.ToArray();
        Generation = generation;
        NotAfterUnixSeconds = notAfterUnixSeconds;
    }

    public ulong Generation { get; }
    public ulong NotAfterUnixSeconds { get; }
    public ReadOnlyMemory<byte> RootProof => _rootProof;

    internal ReadOnlySpan<byte> Record => _record ?? throw new ObjectDisposedException(nameof(GatewayPqIdentity));
    internal byte[] CopyPayload() => Record.Slice(_payloadOffset, _payloadLength).ToArray();
    internal ReadOnlySpan<byte> BoundRootIdentity =>
        Record.Slice(_payloadOffset + _payloadLength, GatewayRotationProof.RootIdentitySize);
    internal ReadOnlySpan<byte> BoundPublicIdentity =>
        GatewayRotationProof.PublicIdentity(Record[(_payloadOffset + _payloadLength)..]);

    internal static GatewayPqIdentity Create(ReadOnlySpan<byte> payload)
    {
        if (payload.Length is < MinimumPayloadSize or > MaximumPayloadSize)
            throw new InvalidDataException("Недопустимый размер записи ключей Gateway.");
        var record = new byte[RecordMagic.Length + payload.Length];
        RecordMagic.CopyTo(record);
        payload.CopyTo(record.AsSpan(RecordMagic.Length));
        return Open(record);
    }

    internal static GatewayPqIdentity CreateRooted(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> proof)
    {
        if (payload.Length is < MinimumPayloadSize or > MaximumPayloadSize ||
            proof.Length != GatewayRotationProof.Size)
            throw new InvalidDataException("Недопустимый размер записи ротации Gateway.");

        int keyOffset = RootedRecordMagic.Length + LengthBytes;
        int keyLength = RecordMagic.Length + payload.Length;
        var record = new byte[keyOffset + keyLength + proof.Length];
        RootedRecordMagic.CopyTo(record);
        BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(RootedRecordMagic.Length), (ushort)keyLength);
        RecordMagic.CopyTo(record.AsSpan(keyOffset));
        payload.CopyTo(record.AsSpan(keyOffset + RecordMagic.Length));
        proof.CopyTo(record.AsSpan(keyOffset + keyLength));
        return Open(record);
    }

    internal static GatewayPqIdentity Open(byte[] record)
    {
        try
        {
            int recordOffset = 0;
            int recordLength = record.Length;
            ReadOnlySpan<byte> proof = default;
            if (record.AsSpan().StartsWith(RootedRecordMagic))
            {
                recordOffset = RootedRecordMagic.Length + LengthBytes;
                if (record.Length < recordOffset)
                    throw new InvalidDataException("В записи ротации Gateway отсутствует длина ключей.");
                recordLength = BinaryPrimitives.ReadUInt16BigEndian(record.AsSpan(RootedRecordMagic.Length));
                if (record.Length != recordOffset + recordLength + GatewayRotationProof.Size)
                    throw new InvalidDataException("Недопустимая длина доказательства ротации Gateway.");
                proof = record.AsSpan(recordOffset + recordLength);
            }

            int payloadOffset = recordOffset + RecordMagic.Length;
            int payloadLength = recordLength - RecordMagic.Length;
            if (payloadLength is < MinimumPayloadSize or > MaximumPayloadSize ||
                !record.AsSpan(recordOffset, recordLength).StartsWith(RecordMagic))
                throw new InvalidDataException("Повреждена запись ключей Gateway.");

            ReadOnlyMemory<byte> payload = record.AsMemory(payloadOffset, payloadLength);
            var mlDsa = ReadFrame(ref payload);
            var p384 = ReadFrame(ref payload);
            if (!payload.IsEmpty)
                throw new InvalidDataException("Лишние данные в записи ключей Gateway.");

            ValidateMlDsa(mlDsa);
            var p384Point = ReadP384Point(p384);
            var claims = proof.IsEmpty ? default : GatewayRotationProof.Read(proof, p384Point.Span);
            return new GatewayPqIdentity(record, payloadOffset, payloadLength, proof, claims.Generation,
                claims.NotAfterUnixSeconds);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(record);
            throw;
        }
    }

    private static ReadOnlyMemory<byte> ReadFrame(ref ReadOnlyMemory<byte> payload)
    {
        if (payload.Length < LengthBytes)
            throw new InvalidDataException("В записи Gateway отсутствует длина ключа.");
        int length = BinaryPrimitives.ReadUInt16BigEndian(payload.Span);
        if (length is 0 or > MaximumComponentSize || length > payload.Length - LengthBytes)
            throw new InvalidDataException("Недопустимая длина ключа Gateway.");

        var key = payload.Slice(LengthBytes, length);
        payload = payload[(LengthBytes + length)..];
        return key;
    }

    internal static ReadOnlyMemory<byte> ReadPkcs8PrivateKey(ReadOnlyMemory<byte> der,
        string algorithmOid, string? parametersOid)
    {
        var encoded = new AsnReader(der, AsnEncodingRules.DER);
        var key = encoded.ReadSequence();
        if (!key.TryReadInt32(out int version) || version != 0)
            throw new InvalidDataException("Недопустимая версия PKCS#8 ключа Gateway.");
        var algorithm = key.ReadSequence();
        if (algorithm.ReadObjectIdentifier() != algorithmOid ||
            (parametersOid is not null && algorithm.ReadObjectIdentifier() != parametersOid))
            throw new InvalidDataException("Недопустимый алгоритм ключа Gateway.");
        algorithm.ThrowIfNotEmpty();
        if (!key.TryReadPrimitiveOctetString(out var secret) || secret.IsEmpty)
            throw new InvalidDataException("В сейфе отсутствует материал закрытого ключа Gateway.");
        key.ThrowIfNotEmpty();
        encoded.ThrowIfNotEmpty();
        return secret;
    }

    private static void ValidateMlDsa(ReadOnlyMemory<byte> der)
    {
        // RFC 9881 кодирует seed ML-DSA как 32 байта в поле [0] IMPLICIT.
        var seed = ReadPkcs8PrivateKey(der, AlgorithmOid, null).Span;
        if (seed.Length != MlDsaSeedSize + 2 || seed[0] != 0x80 || seed[1] != MlDsaSeedSize)
            throw new InvalidDataException("Для Gateway требуется seed-форма ML-DSA-87.");
    }

    private static ReadOnlyMemory<byte> ReadP384Point(ReadOnlyMemory<byte> der)
    {
        var encoded = new AsnReader(ReadPkcs8PrivateKey(der, EcPublicKeyOid, Secp384r1Oid),
            AsnEncodingRules.DER);
        var key = encoded.ReadSequence();
        if (!key.TryReadInt32(out int version) || version != 1 ||
            !key.TryReadPrimitiveOctetString(out var scalar) || scalar.Length != P384ScalarSize ||
            scalar.Span.IndexOfAnyExcept((byte)0) < 0)
            throw new InvalidDataException("Недопустимый закрытый ключ P-384 для Gateway.");

        // Кривая задаётся внешним AlgorithmIdentifier. OpenSSL проверяет соответствие пары.
        var publicKey = key.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true));
        if (!publicKey.TryReadPrimitiveBitString(out int unusedBits, out var point) ||
            unusedBits != 0 || point.Length != P384PointSize || point.Span[0] != 0x04)
            throw new InvalidDataException("Для Gateway требуется несжатая точка P-384.");
        publicKey.ThrowIfNotEmpty();
        key.ThrowIfNotEmpty();
        encoded.ThrowIfNotEmpty();
        return point;
    }

    // Оба ключа передаются только по унаследованному stdin дочернего процесса.
    public ValueTask WriteToAsync(Stream destination, CancellationToken token)
    {
        byte[] record = _record ?? throw new ObjectDisposedException(nameof(GatewayPqIdentity));
        return destination.WriteAsync(record.AsMemory(_payloadOffset, _payloadLength), token);
    }

    public void Dispose()
    {
        if (_record is { } record)
        {
            _record = null;
            CryptographicOperations.ZeroMemory(record);
            if (_rootProof is not null)
                CryptographicOperations.ZeroMemory(_rootProof);
        }
    }
}
