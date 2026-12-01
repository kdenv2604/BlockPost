using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Http;

namespace BlockPost.Audit;

public sealed record ConnectionSource(IPAddress? DirectIp, IPAddress? ForwardedIp)
{
    /// <summary>Определяет сетевой источник до изменения RemoteIpAddress обработчиками прокси.</summary>
    public static ConnectionSource Observe(HttpContext context, IReadOnlyCollection<IPAddress> trustedProxies)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(trustedProxies);

        var directIp = context.Connection.RemoteIpAddress;
        if (directIp is null)
            return new(null, null);

        directIp = Normalize(directIp);
        if (!trustedProxies.Any(proxy => directIp.Equals(Normalize(proxy))))
            return new(directIp, null);

        return new(directIp, ReadForwardedIp(context));
    }

    /// <summary>Читает адрес на отдельном Unix-сокете, доступном только доверенному прокси.</summary>
    public static ConnectionSource ObserveTrustedUnixProxy(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Connection.RemoteIpAddress is { } remote
            ? new(Normalize(remote), null)
            : new(null, ReadForwardedIp(context));
    }

    private static IPAddress? ReadForwardedIp(HttpContext context)
    {
        // Доверенный nginx заменяет входной заголовок одним наблюдаемым адресом.
        // Повторяющийся заголовок или цепочку адресов оставляем без атрибуции.
        var forwarded = context.Request.Headers["X-Forwarded-For"];
        if (forwarded.Count != 1 || forwarded[0] is not { } header)
            return null;

        var candidate = header.AsSpan().Trim();
        if (candidate.IndexOfAny(",[]%/".AsSpan()) >= 0 || !IPAddress.TryParse(candidate, out var forwardedIp))
            return null;

        // TryParse принимает сокращённые и восьмеричные формы IPv4. Для журнала
        // принимаем только обычную десятичную запись из четырёх частей.
        if (forwardedIp.AddressFamily == AddressFamily.InterNetwork &&
            !candidate.SequenceEqual(forwardedIp.ToString().AsSpan()))
            return null;

        return Normalize(forwardedIp);
    }

    private static IPAddress Normalize(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
}
