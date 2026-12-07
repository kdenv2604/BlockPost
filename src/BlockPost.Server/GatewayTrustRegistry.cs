using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json.Serialization;
using BlockPost;
using BlockPost.Exchange;

internal sealed record GatewayTrustEntry(string SigningSpki, string Role, string[] Origins, string? Name,
    string[]? TcpRoutes = null)
{
    [JsonIgnore]
    public bool IsLearned { get; init; }
}

internal sealed class GatewayTrustRegistry
{
    private const int MaximumRegistryBytes = 256 * 1024;
    private readonly string _path;
    private readonly HttpRouteTable _httpRoutes;
    private readonly TcpRouteTable _tcpRoutes;
    private readonly ManualTrustStore? _manual;
    private readonly LearningStore? _learning;
    private readonly Func<string, byte[]>? _validateIdentity;

    private sealed record PqTrustEntry(string PeerIdentity, string Role, string[] Origins, string? Name,
        string[]? TcpRoutes);

    public GatewayTrustRegistry(string path, HttpRouteTable httpRoutes, TcpRouteTable tcpRoutes,
        ManualTrustStore? manual = null, LearningStore? learning = null, Func<string, byte[]>? validateIdentity = null)
    {
        if (!Path.IsPathFullyQualified(path))
            throw new ArgumentException("Укажите абсолютный путь реестра доверия.", nameof(path));
        _path = Path.GetFullPath(path);
        _httpRoutes = httpRoutes;
        _tcpRoutes = tcpRoutes;
        _manual = manual;
        _learning = learning;
#if BLOCKPOST_GATEWAY_ONLY
        ArgumentNullException.ThrowIfNull(validateIdentity);
#endif
        _validateIdentity = validateIdentity;
        ReadEntries();
    }

    public GatewayTrustEntry? Find(string keyId, IReadOnlySet<string>? wanKeyIds = null)
    {
        if (wanKeyIds is not null && !wanKeyIds.Contains(keyId))
            return null;

        var explicitEntry = FindExplicit(keyId);
        // Внешний список ограничивает явные допуски. Записи обучения действуют только
        // на локальном входе, даже если их отпечаток по ошибке добавили во внешний список.
        if (wanKeyIds is not null)
            return explicitEntry?.Role == PeerRoleNames.Gateway ? explicitEntry : null;
        if (explicitEntry is not null)
            return explicitEntry;

        string fingerprint = "SHA256:" + Convert.ToHexString(Base64Url.DecodeFromChars(keyId));
        return _learning?.FindTrusted(fingerprint) is { } learned
            ? new(learned.SigningSpki, learned.Role, learned.Origins, learned.Name, learned.TcpRoutes) { IsLearned = true }
            : null;
    }

    private GatewayTrustEntry? FindExplicit(string keyId)
    {
        if (ReadEntries().TryGetValue(keyId, out var configured))
            return configured;
        return _manual?.Find(keyId) is { } saved
            ? CompactJose.Deserialize<GatewayTrustEntry>(System.Text.Encoding.UTF8.GetBytes(saved))
            : null;
    }

    public bool AddManually(GatewayTrustEntry entry)
    {
        var publicKey = ValidateEntry(entry);
        string keyId = CompactJose.GetKeyId(publicKey);
        return !ReadEntries().ContainsKey(keyId) && _manual is not null &&
            _manual.Add(keyId, "SHA256:" + Convert.ToHexString(SHA256.HashData(publicKey)),
                System.Text.Encoding.UTF8.GetString(CompactJose.Serialize(entry)));
    }

    public bool HasExplicitTrust(string keyId) => ReadEntries().ContainsKey(keyId) || _manual?.Find(keyId) is not null;

    private Dictionary<string, GatewayTrustEntry> ReadEntries()
    {
        for (var parent = Directory.GetParent(_path); parent is not null; parent = parent.Parent)
        {
            if ((parent.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                throw new InvalidDataException("Каталог реестра доверия должен быть физическим.");
        }
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        if ((File.GetAttributes(_path) & excluded) != 0 ||
            !OperatingSystem.IsWindows() && File.GetUnixFileMode(_path) is not (owner or UnixFileMode.UserRead))
            throw new InvalidDataException("Реестр доверия должен быть защищённым файлом.");

        using var file = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        byte[] bytes = new byte[MaximumRegistryBytes + 1];
        int size = file.ReadAtLeast(bytes, bytes.Length, false);
        if (size is 0 or > MaximumRegistryBytes)
            throw new InvalidDataException("Недопустимый размер реестра доверия.");
        var entries = _validateIdentity is null
            ? CompactJose.Deserialize<GatewayTrustEntry[]>(bytes.AsSpan(0, size))
            : CompactJose.Deserialize<PqTrustEntry[]>(bytes.AsSpan(0, size)).Select(entry => entry is null
                ? throw new InvalidDataException("Пустая запись реестра доверия Gateway.")
                : new GatewayTrustEntry(entry.PeerIdentity, entry.Role, entry.Origins, entry.Name, entry.TcpRoutes));
        var byKey = new Dictionary<string, GatewayTrustEntry>(StringComparer.Ordinal);
        foreach (var entry in entries)
        {
            var publicKey = ValidateEntry(entry);
            if (!byKey.TryAdd(CompactJose.GetKeyId(publicKey), entry))
                throw new InvalidDataException("В реестре доверия повторяется открытый ключ.");
        }
        return byKey;
    }

    private byte[] ValidateEntry(GatewayTrustEntry entry)
    {
        if (entry is null || entry.Role is not (PeerRoleNames.Client or PeerRoleNames.Gateway) ||
            entry.SigningSpki is not { Length: > 0 } || entry.Origins is null ||
            entry.Origins.Length + (entry.TcpRoutes?.Length ?? 0) == 0 ||
            entry.Origins.Any(origin => !_httpRoutes.ContainsOrigin(origin)) ||
            entry.TcpRoutes?.Any(route => route is null || !_tcpRoutes.TryResolve(route, out _)) == true ||
            entry.Name is { } name && (name.Length is 0 or > 128 || name.Any(char.IsControl)))
            throw new InvalidDataException("Некорректная запись доверия.");

        if (_validateIdentity is not null)
            return _validateIdentity(entry.SigningSpki);
#if BLOCKPOST_GATEWAY_ONLY
        throw new InvalidOperationException("Для Gateway требуется проверка постквантового ключа.");
#else
        if (entry.SigningSpki.Length > 512)
            throw new InvalidDataException("Недопустимый размер открытого ключа в реестре доверия.");
        var publicKey = Convert.FromBase64String(entry.SigningSpki);
        if (Convert.ToBase64String(publicKey) != entry.SigningSpki)
            throw new InvalidDataException("Неканонический открытый ключ в реестре доверия.");
        using ECDsa signingKey = CompactJose.ImportSignatureKey(publicKey);
        return publicKey;
#endif
    }
}
