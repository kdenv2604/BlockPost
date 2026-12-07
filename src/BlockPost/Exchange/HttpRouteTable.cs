using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace BlockPost.Exchange;

public sealed record PullBodyLimits(long? MaximumRequestBodyBytes = null, long? MaximumResponseBodyBytes = null)
{
    public const int RequiredEnvelopeBytes = 2 * 1024 * 1024;
    [JsonIgnore]
    public bool IsValid => MaximumRequestBodyBytes is not < 0 && MaximumResponseBodyBytes is not < 0;
}

public sealed record HttpRouteDefinition(string Origin, string UpstreamHost, int UpstreamPort, PullBodyLimits? PullBodyLimits = null)
{
    public string? UpstreamAuthority { get; init; }
    public string? AllowedPath { get; init; }
}
public sealed record AstraDestination(Uri UpstreamUri, string HostHeader, PullBodyLimits? PullBodyLimits = null);

/// <summary>Направляет HTTP-запросы только на заранее настроенные назначения.</summary>
public sealed class HttpRouteTable
{
    private const string OriginPrefix = "http://";
    private readonly Dictionary<string, (string Upstream, string HostHeader, string? AllowedPath, PullBodyLimits? Limits)>
        _routes = new(StringComparer.Ordinal);

    public HttpRouteTable(IEnumerable<HttpRouteDefinition> definitions)
    {
        ArgumentNullException.ThrowIfNull(definitions);
        foreach (var definition in definitions)
        {
            if (definition is null || !IsCanonicalOrigin(definition.Origin))
                throw new ArgumentException("Маршрут должен задавать точный канонический HTTP или HTTPS origin.", nameof(definitions));
            string? host = NormalizeUpstreamHost(definition.UpstreamHost);
            if (host is null || definition.UpstreamPort is < 1 or > 65535)
                throw new ArgumentException("Для маршрута требуется фиксированное имя или IP и допустимый порт сервиса.",
                    nameof(definitions));
            if (definition.PullBodyLimits is { IsValid: false })
                throw new ArgumentException("Пределы тела запроса и ответа маршрута должны быть неотрицательными.", nameof(definitions));
            if (definition.UpstreamAuthority is { } authority && !IsCanonicalOrigin(OriginPrefix + authority))
                throw new ArgumentException("Для Host сервиса укажите каноническое имя или IP с допустимым портом.", nameof(definitions));
            if (definition.AllowedPath is { } path && (!IsSafeRequestTarget(path) || path.Contains('?')))
                throw new ArgumentException("Разрешённый путь должен быть абсолютным путём HTTP без параметров.", nameof(definitions));

            string upstream = OriginPrefix + host + ':' + definition.UpstreamPort.ToString(CultureInfo.InvariantCulture);
            // Условный origin служит идентификатором обмена. Адрес и Host приложения задаёт получатель.
            string hostHeader = definition.UpstreamAuthority ?? new Uri(definition.Origin).Authority;
            if (!_routes.TryAdd(definition.Origin, (upstream, hostHeader, definition.AllowedPath, definition.PullBodyLimits)))
                throw new ArgumentException("Один HTTP origin указан в таблице маршрутов несколько раз.", nameof(definitions));
        }
    }

    public bool ContainsOrigin(string? origin) => origin is not null && _routes.ContainsKey(origin);

    public bool TryResolve(string? origin, string? rawTarget, [NotNullWhen(true)] out AstraDestination? destination)
    {
        destination = null;
        if (origin is null || !_routes.TryGetValue(origin, out var route) || !IsSafeRequestTarget(rawTarget))
            return false;
        if (route.AllowedPath is { } allowedPath)
        {
            int query = rawTarget.IndexOf('?');
            if (!rawTarget.AsSpan(0, query < 0 ? rawTarget.Length : query).SequenceEqual(allowedPath))
                return false;
        }

        // Склеиваем фиксированный origin и проверенный origin-form target. Сочетание
        // base URI с относительным URI могло бы подменить upstream, а обычный Uri
        // нормализовал бы экранирование и сегменты пути до пересылки запроса.
        var options = new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true };
        if (!Uri.TryCreate(route.Upstream + rawTarget, options, out var upstreamUri) ||
            !string.Equals(upstreamUri.PathAndQuery, rawTarget, StringComparison.Ordinal))
            return false;

        destination = new(upstreamUri, route.HostHeader, route.Limits);
        return true;
    }

    private static bool IsCanonicalOrigin(string? origin) => origin is not null &&
        origin.All(character => character is >= '!' and <= '~') &&
        Uri.TryCreate(origin, UriKind.Absolute, out var uri) &&
        (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps) &&
        uri.HostNameType is UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6 &&
        uri.Port is > 0 and <= 65535 && uri.UserInfo.Length == 0 &&
        string.Equals(origin, uri.GetLeftPart(UriPartial.Authority), StringComparison.Ordinal);

    private static string? NormalizeUpstreamHost(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Any(character =>
                character is < '!' or > '~' or '/' or '\\' or '@' or '?' or '#' or '%' or '*'))
            return null;

        if (value.Contains(':'))
        {
            string ipv6 = value.StartsWith('[') && value.EndsWith(']') ? value[1..^1] : value;
            // TryParse также принимает литерал в скобках с портом. Порт маршрута
            // уже задаётся отдельно, поэтому разбираем только сам адрес.
            return !ipv6.Contains('[') && !ipv6.Contains(']') &&
                IPAddress.TryParse(ipv6, out var address) && address.AddressFamily == AddressFamily.InterNetworkV6
                ? "[" + address + "]" : null;
        }

        if (IPAddress.TryParse(value, out var ipv4))
            return ipv4.ToString() == value ? value : null;
        return Uri.CheckHostName(value) == UriHostNameType.Dns ? value.ToLowerInvariant() : null;
    }

    private static bool IsSafeRequestTarget([NotNullWhen(true)] string? rawTarget)
    {
        if (string.IsNullOrEmpty(rawTarget) || rawTarget[0] != '/' ||
            rawTarget.StartsWith("//", StringComparison.Ordinal) ||
            rawTarget.StartsWith("/%2f", StringComparison.OrdinalIgnoreCase) ||
            rawTarget.StartsWith("/%5c", StringComparison.OrdinalIgnoreCase))
            return false;

        for (int i = 0; i < rawTarget.Length; i++)
        {
            char character = rawTarget[i];
            if (character is < '!' or > '~' or '#' or '\\')
                return false;
            if (character != '%')
                continue;

            // Проверяем экранирование без декодирования, чтобы сохранить байты
            // пути и query, включая регистр hex-цифр и повторяющиеся параметры.
            if (i + 2 >= rawTarget.Length || !char.IsAsciiHexDigit(rawTarget[i + 1]) ||
                !char.IsAsciiHexDigit(rawTarget[i + 2]))
                return false;
            i += 2;
        }
        return true;
    }
}
