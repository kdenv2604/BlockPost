using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using BlockPost.Exchange;

internal sealed record GatewayOutboundRoute(string Authority, string Route, Uri? Quic, Uri? Wss, Uri? Tcp,
    string? PeerIdentity);

internal sealed record GatewayCarrierClientIdentity(string CertificateFile, string PrivateKeyFile);

internal sealed record GatewayOutboundSettings(int ListenPort, IReadOnlyDictionary<string, GatewayOutboundRoute> Routes,
    byte[]? ProxyAuthorizationHash, GatewayCarrierClientIdentity? ClientIdentity)
{
    private sealed record Configuration(int ListenPort, RouteConfiguration[] Routes, string? ProxyTokenCredential = null,
        string? ClientCertificateFile = null, string? ClientPrivateKeyFile = null);

    private sealed record RouteConfiguration(string Authority, string Route, string? Quic = null, string? Wss = null,
        string? Tcp = null, string? PeerIdentity = null, string? SigningSpki = null,
        string? EncryptionSpki = null, string? IntroductionFile = null, bool AllowLearning = false);

    public static GatewayOutboundSettings Load(string path)
    {
        var config = LocalRelaySettings.LoadConfig<Configuration>(path, "BLOCKPOST_OUTBOUND_CONFIG");
        if (config.ListenPort is < 1 or > 65535 || config.Routes is null)
            throw new InvalidDataException("Недопустимый порт или список исходящих маршрутов BlockPost.");
        GatewayCarrierClientIdentity? clientIdentity = null;
        if (config.ClientCertificateFile is not null || config.ClientPrivateKeyFile is not null)
        {
            if (config.ClientCertificateFile is not { } certificate || !Path.IsPathFullyQualified(certificate) ||
                config.ClientPrivateKeyFile is not { } key || !Path.IsPathFullyQualified(key))
                throw new InvalidDataException("Клиентский сертификат и ключ транспорта требуют двух абсолютных путей.");
            clientIdentity = new GatewayCarrierClientIdentity(certificate, key);
        }

        var routes = new Dictionary<string, GatewayOutboundRoute>(StringComparer.Ordinal);
        foreach (var entry in config.Routes)
        {
            if (entry is null || !GatewayConnectRequest.TryNormalizeAuthority(entry.Authority, out string authority))
                throw new InvalidDataException("Для исходящего маршрута требуется точный адрес CONNECT.");
            GatewaySecureTunnel.RequireRoute(entry.Route);
            Uri? quic = ReadEndpoint(entry.Quic, "quic", "");
            Uri? wss = ReadEndpoint(entry.Wss, "wss", "/blockpost/v1/tunnel");
            Uri? tcp = ReadEndpoint(entry.Tcp, "tls", "");
            if (quic is null && wss is null && tcp is null)
                throw new InvalidDataException("Для исходящего маршрута требуется хотя бы один транспорт.");

            if (entry.SigningSpki is not null || entry.EncryptionSpki is not null)
                throw new InvalidDataException("Старые ключи маршрута заменяются парой peerIdentity.");
            if (entry.PeerIdentity is { } identity)
                _ = GatewayPeerIdentity.ParseReference(identity);
            else if (!entry.AllowLearning)
                throw new InvalidDataException("Укажите проверенную peerIdentity или включите allowLearning для исходящего маршрута.");
            var route = new GatewayOutboundRoute(authority, entry.Route, quic, wss, tcp, entry.PeerIdentity);
            if (!routes.TryAdd(authority, route))
                throw new InvalidDataException("Адрес CONNECT повторяется в исходящих маршрутах.");
        }

        return new GatewayOutboundSettings(config.ListenPort, routes,
            config.ProxyTokenCredential is { } credential ? LoadProxyAuthorizationHash(credential) : null, clientIdentity);
    }

    private static byte[] LoadProxyAuthorizationHash(string credential)
    {
        if (credential.Length == 0 || credential is "." or ".." ||
            !credential.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-'))
            throw new InvalidDataException("Для proxyTokenCredential требуется имя файла учётных данных.");
        string? configuredDirectory = Environment.GetEnvironmentVariable("CREDENTIALS_DIRECTORY");
        if (string.IsNullOrEmpty(configuredDirectory) || !Path.IsPathFullyQualified(configuredDirectory))
            throw new InvalidDataException("Для proxyTokenCredential нужен абсолютный CREDENTIALS_DIRECTORY.");
        var directory = new DirectoryInfo(configuredDirectory);
        if (!directory.Exists || directory.LinkTarget is not null ||
            (directory.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("CREDENTIALS_DIRECTORY должен указывать на обычный каталог.");
        var file = new FileInfo(Path.Combine(directory.FullName, credential));
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        if (!file.Exists || file.LinkTarget is not null || (file.Attributes & excluded) != 0)
            throw new InvalidDataException("Файл proxyTokenCredential отсутствует или имеет недопустимый тип.");

        ReadOnlySpan<byte> prefix = GatewayConnectRequest.ProxyUserPrefix;
        int maximumTokenLength = GatewayConnectRequest.MaximumProxyTokenLength;
        Span<byte> basicCredentials = stackalloc byte[prefix.Length + maximumTokenLength + 3];
        Span<byte> decoded = stackalloc byte[Base64Url.GetMaxDecodedLength(maximumTokenLength)];
        Span<byte> canonical = stackalloc byte[maximumTokenLength];
        try
        {
            // Читаем напрямую в очищаемый буфер, без второй копии токена в буфере FileStream.
            using var input = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 1);
            Span<byte> raw = basicCredentials[prefix.Length..];
            int length = input.ReadAtLeast(raw, raw.Length, throwOnEndOfStream: false);
            ReadOnlySpan<byte> encoded = raw[..length];
            if (encoded.EndsWith("\r\n"u8))
                encoded = encoded[..^2];
            else if (encoded.EndsWith("\n"u8))
                encoded = encoded[..^1];

            if (encoded.Length > maximumTokenLength ||
                Base64Url.DecodeFromUtf8(encoded, decoded, out _, out int bytesWritten) != OperationStatus.Done ||
                bytesWritten < 32 ||
                !encoded.SequenceEqual(canonical[..Base64Url.EncodeToUtf8(decoded[..bytesWritten], canonical)]))
                throw new InvalidDataException("proxyTokenCredential должен содержать канонический base64url от 32 байт.");
            prefix.CopyTo(basicCredentials);
            return SHA256.HashData(basicCredentials[..(prefix.Length + encoded.Length)]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(basicCredentials);
            CryptographicOperations.ZeroMemory(decoded);
            CryptographicOperations.ZeroMemory(canonical);
        }
    }

    private static Uri? ReadEndpoint(string? value, string scheme, string routePath)
    {
        if (value is null)
            return null;

        string prefix = scheme + "://";
        if (!value.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Недопустимая схема транспорта исходящего маршрута.");
        int separator = value.IndexOf('/', prefix.Length);
        string path = separator < 0 ? "" : value[separator..];
        string authority = separator < 0 ? value[prefix.Length..] : value[prefix.Length..separator];
        if ((path != routePath && (routePath != "" || path != "/")) ||
            !GatewayConnectRequest.TryNormalizeAuthority(authority, out string normalized))
            throw new InvalidDataException("Недопустимый адрес транспорта исходящего маршрута.");
        return new Uri(prefix + normalized + routePath, UriKind.Absolute);
    }

}
