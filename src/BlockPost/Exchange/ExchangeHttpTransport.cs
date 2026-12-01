using GoTls.Transport;

namespace BlockPost.Exchange;

internal static class ExchangeHttpTransport
{
    internal static bool UsesGoTls(Uri endpoint) =>
        OperatingSystem.IsWindows() && endpoint.Scheme == Uri.UriSchemeHttps;

    internal static HttpClient Create(Uri endpoint, SocketsHttpHandler handler, bool ipv4Only = false)
    {
        // Each exchange instance has one configured endpoint. Its plaintext and
        // authenticated HTTPS traffic never share a connection pool.
        HttpMessageHandler transport = UsesGoTls(endpoint)
            ? GoTlsHttpHandler.Create(handler, ipv4Only: ipv4Only)
            : handler;
        return new HttpClient(transport) { Timeout = Timeout.InfiniteTimeSpan };
    }
}
