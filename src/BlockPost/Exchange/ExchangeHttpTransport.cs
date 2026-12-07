using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using GoTls.Transport;

namespace BlockPost.Exchange;

internal static class ExchangeHttpTransport
{
    internal static bool UsesGoTls(Uri endpoint) =>
        OperatingSystem.IsWindows() && endpoint.Scheme == Uri.UriSchemeHttps;

    internal static HttpClient Create(Uri endpoint, SocketsHttpHandler handler, bool ipv4Only = false,
        int? gatewayConnectPort = null)
    {
        if (gatewayConnectPort is { } port)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(port, 1, nameof(gatewayConnectPort));
            ArgumentOutOfRangeException.ThrowIfGreaterThan(port, 65535, nameof(gatewayConnectPort));
            string host = endpoint.HostNameType == UriHostNameType.IPv6 ? endpoint.Host : endpoint.IdnHost;
            string authority = string.Create(CultureInfo.InvariantCulture, $"{host}:{endpoint.Port}");
            byte[] request = Encoding.ASCII.GetBytes($"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
            handler.UseProxy = false;
            handler.ConnectCallback = (_, token) => ConnectThroughGatewayAsync(port, request, token);
            return new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        }

        // Each exchange instance has one configured endpoint. Its plaintext and
        // authenticated HTTPS traffic never share a connection pool.
        HttpMessageHandler transport = UsesGoTls(endpoint)
            ? GoTlsHttpHandler.Create(handler, ipv4Only: ipv4Only)
            : handler;
        return new HttpClient(transport) { Timeout = Timeout.InfiniteTimeSpan };
    }

    private static async ValueTask<Stream> ConnectThroughGatewayAsync(int port, byte[] request, CancellationToken token)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        NetworkStream? stream = null;
        try
        {
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port), token);
            stream = new NetworkStream(socket, ownsSocket: true);
            await stream.WriteAsync(request, token);

            var header = new byte[4096];
            // Читаем ровно заголовок CONNECT, чтобы не потерять первые байты ответа сервиса.
            for (int length = 1; length <= header.Length; length++)
            {
                await stream.ReadExactlyAsync(header.AsMemory(length - 1, 1), token);
                var response = header.AsSpan(0, length);
                if (!response.EndsWith("\r\n\r\n"u8))
                    continue;
                int lineEnd = response.IndexOf("\r\n"u8);
                if (!response[..lineEnd].SequenceEqual("HTTP/1.1 200 Connection Established"u8))
                    throw new HttpRequestException("Шлюз BlockPost отклонил CONNECT.");
                return stream;
            }
            throw new HttpRequestException("Слишком длинный ответ CONNECT от шлюза BlockPost.");
        }
        catch
        {
            if (stream is not null)
                await stream.DisposeAsync();
            else
                socket.Dispose();
            throw;
        }
    }
}
