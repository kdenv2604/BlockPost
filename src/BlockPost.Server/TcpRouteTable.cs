using System.Diagnostics.CodeAnalysis;

internal sealed record TcpRouteDefinition(string Name, string UpstreamHost, int UpstreamPort);

internal sealed class TcpRouteTable
{
    private readonly Dictionary<string, TcpRouteDefinition> _routes = new(StringComparer.Ordinal);

    public TcpRouteTable(IEnumerable<TcpRouteDefinition> definitions)
    {
        ArgumentNullException.ThrowIfNull(definitions);
        foreach (var route in definitions)
        {
            if (route is null || route.Name is not { Length: > 0 and <= 64 } ||
                route.Name.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-' or '_')) ||
                route.UpstreamHost is not { Length: > 0 and <= 253 } ||
                Uri.CheckHostName(route.UpstreamHost) == UriHostNameType.Unknown ||
                route.UpstreamPort is < 1 or > 65535 || !_routes.TryAdd(route.Name, route))
                throw new InvalidDataException("Некорректный или повторяющийся TCP-маршрут BlockPost.");
        }
    }

    public bool TryResolve(string name, [NotNullWhen(true)] out TcpRouteDefinition? route) =>
        _routes.TryGetValue(name, out route);
}
