using BlockPost.Exchange;

internal sealed record GatewayOutboundRoute(string Authority, string Route, Uri? Quic, Uri? Wss, Uri? Tcp,
    string? SigningSpki, string? IntroductionFile);

internal sealed record GatewayOutboundSettings(int ListenPort, IReadOnlyDictionary<string, GatewayOutboundRoute> Routes)
{
    private sealed record Configuration(int ListenPort, RouteConfiguration[] Routes);

    private sealed record RouteConfiguration(string Authority, string Route, string? Quic = null, string? Wss = null,
        string? Tcp = null, string? SigningSpki = null, string? EncryptionSpki = null, string? IntroductionFile = null);

    public static GatewayOutboundSettings Load(string path)
    {
        var config = LocalRelaySettings.LoadConfig<Configuration>(path, "BLOCKPOST_OUTBOUND_CONFIG");
        if (config.ListenPort is < 1 or > 65535 || config.Routes is null)
            throw new InvalidDataException("Недопустимый порт или список исходящих маршрутов BlockPost.");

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

            if (entry.SigningSpki is { } signingSpki)
                ValidateSigningKey(signingSpki);
            var route = new GatewayOutboundRoute(authority, entry.Route, quic, wss, tcp,
                entry.SigningSpki, entry.IntroductionFile);
            if (!routes.TryAdd(authority, route))
                throw new InvalidDataException("Адрес CONNECT повторяется в исходящих маршрутах.");
        }

        return new GatewayOutboundSettings(config.ListenPort, routes);
    }

    public static void ValidateSigningKey(string signingSpki)
    {
        using var signer = CompactJose.ImportSignatureKey(ReadSpki(signingSpki, 128));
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

    private static byte[] ReadSpki(string value, int maximumLength)
    {
        if (value is not { Length: > 0 } || value.Length > maximumLength)
            throw new FormatException("Недопустимый размер открытого ключа партнёра.");
        byte[] bytes = Convert.FromBase64String(value);
        if (Convert.ToBase64String(bytes) != value)
            throw new FormatException("Требуется открытый ключ партнёра в каноническом Base64.");
        return bytes;
    }
}
