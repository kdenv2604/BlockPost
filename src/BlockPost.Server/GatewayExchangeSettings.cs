using System.Net;
using System.Net.Sockets;
using BlockPost;
using BlockPost.Exchange;

internal sealed record GatewayExchangeSettings(
    string? SocketPath,
    int? TestHttpPort,
    string? AllowedPeerIp,
    string DatabaseFile,
    string SqliteLibrary,
    string TrustFile,
    int MaximumEnvelopeBytes,
    int MaximumBodyBytes,
    int MaximumLifetimeSeconds,
    int AllowedClockSkewSeconds,
    int UpstreamTimeoutSeconds,
    HttpRouteDefinition[] HttpRoutes,
    TcpRouteDefinition[] TcpRoutes,
    int MaximumConcurrentTunnels,
    int MaximumTunnelHandshakeBytes,
    GatewayPullSettings? Pull = null,
    GatewayWanSettings? Wan = null,
    int? TunnelHttpPort = null,
    int PreAuthTimeoutSeconds = 5,
    int MaximumPendingHandshakes = 16,
    int MaximumPendingHandshakesPerIp = 2)
{
    public int IdentityRotationAfterDays { get; init; } = 14;
    public int IdentityLifetimeDays { get; init; } = 21;

    public static GatewayExchangeSettings Load(string path)
    {
        if (!Path.IsPathFullyQualified(path))
            throw new ArgumentException("BLOCKPOST_EXCHANGE_CONFIG должен быть абсолютным путём.");
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        if ((File.GetAttributes(path) & excluded) != 0)
            throw new InvalidDataException("Для настроек обмена нужен обычный файл.");
        using var input = File.OpenRead(path);
        Span<byte> content = stackalloc byte[8193];
        int length = input.ReadAtLeast(content, content.Length, false);
        if (length is 0 or > 8192)
            throw new InvalidDataException("Недопустимый размер файла настроек обмена.");
        var settings = CompactJose.Deserialize<GatewayExchangeSettings>(content[..length]);
        bool unixSocket = settings.TunnelHttpPort is null && settings.SocketPath is { } socket && Path.IsPathFullyQualified(socket) &&
            settings.TestHttpPort is null && settings.AllowedPeerIp is null;
        bool testHttp = settings.TunnelHttpPort is null && settings.SocketPath is null && settings.TestHttpPort is >= 1024 and <= 65535 &&
            IPAddress.TryParse(settings.AllowedPeerIp, out var peer) && peer.AddressFamily == AddressFamily.InterNetwork;
        bool wanOnly = settings.TunnelHttpPort is null && settings.Wan is not null && settings.SocketPath is null && settings.TestHttpPort is null &&
            settings.AllowedPeerIp is null;
        bool tunnelHttp = settings is { TunnelHttpPort: >= 1 and <= 65535, SocketPath: null,
            TestHttpPort: null, AllowedPeerIp: null, Wan: null };
        if ((!unixSocket && !testHttp && !wanOnly && !tunnelHttp) || !Path.IsPathFullyQualified(settings.DatabaseFile) ||
            !Path.IsPathFullyQualified(settings.SqliteLibrary) || !Path.IsPathFullyQualified(settings.TrustFile) ||
            settings.MaximumEnvelopeBytes is < 2048 or > 64 * 1024 * 1024 ||
            settings.MaximumBodyBytes < 1 || settings.MaximumBodyBytes > settings.MaximumEnvelopeBytes ||
            settings.MaximumLifetimeSeconds is < 1 or > 3600 ||
            settings.AllowedClockSkewSeconds is < 0 or > 300 ||
            settings.UpstreamTimeoutSeconds is < 1 or > 3600 || settings.HttpRoutes is null ||
            settings.TcpRoutes is null || settings.HttpRoutes.Length + settings.TcpRoutes.Length == 0 ||
            settings.MaximumConcurrentTunnels is < 1 or > 1024 ||
            settings.PreAuthTimeoutSeconds is < 1 or > 30 ||
            settings.MaximumPendingHandshakes is < 1 or > 1024 ||
            settings.MaximumPendingHandshakesPerIp < 1 ||
            settings.MaximumPendingHandshakesPerIp > settings.MaximumPendingHandshakes ||
            settings.IdentityRotationAfterDays is < 1 or > 365 ||
            settings.IdentityLifetimeDays is < 2 or > 366 ||
            settings.IdentityRotationAfterDays >= settings.IdentityLifetimeDays ||
            settings.MaximumTunnelHandshakeBytes is < 2048 or > 65536 ||
            settings.Pull is { } pull && (settings.MaximumEnvelopeBytes < PullBodyLimits.RequiredEnvelopeBytes ||
                pull.MaximumSpoolBytes is <= 0 ||
                pull.MaximumConcurrentTransfers is < TransferLimitStore.Minimum or > TransferLimitStore.Maximum ||
                pull.MaximumQueuedTransfers is < TransferLimitStore.MinimumQueueMaximum or > TransferLimitStore.MaximumQueueMaximum ||
                pull.IdleSeconds is < 30 or > 3600 || pull.DefaultBodyLimits is { IsValid: false }))
            throw new InvalidDataException("Проверьте пути и пределы обмена BlockPost.");
        if (settings.Wan is { } wan)
        {
            if (testHttp)
                throw new InvalidDataException("Нельзя совмещать внешний вход и тестовый HTTP-порт.");
            wan.RequireSeparateSocket(settings.SocketPath);
            _ = wan.ReadUdpEndpoint();
        }
        return settings;
    }
}

internal sealed record GatewayPullSettings(long? MaximumSpoolBytes = null, int? MaximumConcurrentTransfers = null, int? IdleSeconds = null,
    PullBodyLimits? DefaultBodyLimits = null, int? MaximumQueuedTransfers = null);

internal sealed record GatewayWanSettings(string SocketPath, string[] SigningFingerprints)
{
    public string? UdpListenAddress { get; init; }
    public int? UdpListenPort { get; init; }

    public IPEndPoint? ReadUdpEndpoint()
    {
        if (UdpListenAddress is null && UdpListenPort is null)
            return null;
        if (UdpListenPort is not (>= 1 and <= 65535) || !IPAddress.TryParse(UdpListenAddress, out var address) ||
            address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast) ||
            address.IsIPv4MappedToIPv6 || address.IsIPv6Multicast ||
            address.AddressFamily == AddressFamily.InterNetwork && address.GetAddressBytes()[0] is >= 224 and <= 239)
            throw new InvalidDataException("Укажите точный IP-адрес и порт UDP внешнего входа.");
        return new IPEndPoint(address, UdpListenPort.Value);
    }

    public void RequireSeparateSocket(params string?[] otherSockets)
    {
        if (string.IsNullOrWhiteSpace(SocketPath) || !Path.IsPathFullyQualified(SocketPath) ||
            Path.EndsInDirectorySeparator(SocketPath))
            throw new InvalidDataException("Укажите абсолютный путь к Unix-сокету внешнего входа.");

        string directory = Path.GetDirectoryName(Path.GetFullPath(SocketPath)) ??
            throw new InvalidDataException("Внешнему входу нужен отдельный каталог Unix-сокета.");
        if (otherSockets.Any(socket => socket is not null && LocalRelaySettings.SharesMount(directory, socket)))
            throw new InvalidDataException("Внешний вход требует отдельного каталога Unix-сокета.");
    }

    public IReadOnlySet<string> ReadSigningKeyIds()
    {
        if (SigningFingerprints is not { Length: > 0 })
            throw new InvalidDataException("Укажите разрешённые отпечатки ключей внешнего входа.");

        const string prefix = "SHA256:";
        var keyIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (string fingerprint in SigningFingerprints)
        {
            if (fingerprint is not { Length: 71 } || !fingerprint.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
                !keyIds.Add(CompactJose.EncodeBase64Url(Convert.FromHexString(fingerprint.AsSpan(prefix.Length)))))
                throw new InvalidDataException("Ожидаются неповторяющиеся отпечатки SHA256 внешнего входа.");
        }
        return keyIds;
    }
}
