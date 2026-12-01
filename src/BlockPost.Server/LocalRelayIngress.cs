using System.Net;
using System.Net.Sockets;
using System.Text;
using BlockPost.Audit;
using BlockPost.Exchange;
using Microsoft.AspNetCore.Http.Features;
using HttpProtocols = Microsoft.AspNetCore.Server.Kestrel.Core.HttpProtocols;

internal sealed record LocalRelayIngressSettings(string[] Addresses, int Port, string SocketPath,
    string[] AllowedSources, long? MaximumRequestBodyBytes = null);

internal static class LocalRelayIngress
{
    public static async Task RunAsync(string configPath)
    {
        var settings = LocalRelaySettings.LoadConfig<LocalRelayIngressSettings>(configPath,
            "BLOCKPOST_LOCAL_RELAY_INGRESS_CONFIG");
        await using var app = Create(settings);
        await app.RunAsync();
    }

    internal static WebApplication Create(LocalRelayIngressSettings settings)
    {
        if (settings.Addresses is not { Length: > 0 and <= 8 } || settings.Port is < 1024 or > 65535 ||
            settings.AllowedSources is not { Length: > 0 and <= 64 } || settings.MaximumRequestBodyBytes is <= 0 ||
            string.IsNullOrEmpty(settings.SocketPath) || !Path.IsPathFullyQualified(settings.SocketPath) ||
            Path.EndsInDirectorySeparator(settings.SocketPath))
            throw new InvalidDataException("Проверьте адреса, источники, порт, лимит и Unix-сокет локального входа.");

        var addresses = settings.Addresses.Select(ParsePrivateAddress).Distinct().ToArray();
        var allowedSources = settings.AllowedSources.Select(LocalRelaySettings.ParseSource).ToArray();
        var socket = new UnixDomainSocketEndPoint(settings.SocketPath);

        // Вход принимает только явно заданные слушатели и определяет источник по TCP.
        // Окружение не должно добавлять адреса или менять IP через ForwardedHeaders.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.WebHost.UseKestrelCore();
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.AddServerHeader = false;
            options.Limits.MaxRequestBodySize = settings.MaximumRequestBodyBytes;
            options.RequestHeaderEncodingSelector = static _ => Encoding.Latin1;
            options.ResponseHeaderEncodingSelector = static _ => Encoding.Latin1;
            foreach (var address in addresses)
                options.Listen(address, settings.Port, listener => listener.Protocols = HttpProtocols.Http1);
        });
        builder.Services.AddSingleton(_ => new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            RequestHeaderEncodingSelector = static (_, _) => Encoding.Latin1,
            ResponseHeaderEncodingSelector = static (_, _) => Encoding.Latin1,
            ConnectCallback = async (_, token) =>
            {
                var connection = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                try
                {
                    await connection.ConnectAsync(socket, token);
                    return new NetworkStream(connection, ownsSocket: true);
                }
                catch
                {
                    connection.Dispose();
                    throw;
                }
            },
        }) { Timeout = Timeout.InfiniteTimeSpan });

        var app = builder.Build();
        var relay = app.Services.GetRequiredService<HttpClient>();
        app.Run(async context =>
        {
            var address = ConnectionSource.Observe(context, []).DirectIp;
            if (address is null || !allowedSources.Any(network => network.Contains(address)))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }
            await ForwardAsync(context, relay, address);
        });
        return app;
    }

    private static async Task ForwardAsync(HttpContext context, HttpClient relay, IPAddress address)
    {
        var request = context.Request;
        var target = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (!ExchangeProtocol.IsOriginFormTarget(target) || HttpMethods.IsConnect(request.Method) ||
            HttpMethods.IsTrace(request.Method) || request.Headers.ContainsKey("Upgrade"))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
        if (!target!.StartsWith("/relay/", StringComparison.Ordinal))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        // При передаче в закрытый сокет сохраняем исходные путь и query, включая %XX.
        var uri = new Uri("http://localhost" + target,
            new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
        using var message = new HttpRequestMessage(new HttpMethod(request.Method), uri);
        if (context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true)
            message.Content = new StreamContent(request.Body);
        else if (request.ContentLength == 0 || request.Headers.Keys.Any(key => key.StartsWith("Content-", StringComparison.OrdinalIgnoreCase)))
            message.Content = new ByteArrayContent([]);
        if (message.Content is not null)
            message.Content.Headers.ContentLength = request.ContentLength;

        var headers = LocalRelayEndpoint.FilterHeaders(request.Headers.SelectMany(field => field.Value
            .OfType<string>().Select(value => new ExchangeHeader(field.Key, value))));
        foreach (var header in headers)
        {
            if (!message.Headers.TryAddWithoutValidation(header.Name, header.Value))
                message.Content?.Headers.TryAddWithoutValidation(header.Name, header.Value);
        }
        // Unix-сокет принимает адрес, выставленный этим процессом после проверки TCP.
        message.Headers.Add("X-Forwarded-For", address.ToString());

        var token = context.RequestAborted;
        try
        {
            using var response = await relay.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, token);
            context.Response.StatusCode = (int)response.StatusCode;
            headers = LocalRelayEndpoint.FilterHeaders(response.Headers.Concat(response.Content.Headers)
                .SelectMany(field => field.Value.Select(value => new ExchangeHeader(field.Key, value))));
            foreach (var header in headers)
                context.Response.Headers.Append(header.Name, header.Value);

            if (context.Response.StatusCode is not (204 or 205 or 304))
            {
                context.Response.ContentLength = response.Content.Headers.ContentLength;
                if (!HttpMethods.IsHead(request.Method))
                    await response.Content.CopyToAsync(context.Response.Body, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (BadHttpRequestException error) when (!context.Response.HasStarted)
        {
            context.Response.Clear();
            context.Response.StatusCode = error.StatusCode;
        }
        catch (HttpRequestException error) when (!context.Response.HasStarted && !token.IsCancellationRequested)
        {
            context.Response.Clear();
            context.Response.StatusCode = error.GetBaseException() is BadHttpRequestException invalidRequest
                ? invalidRequest.StatusCode : StatusCodes.Status502BadGateway;
        }
    }

    private static IPAddress ParsePrivateAddress(string text)
    {
        if (!IPAddress.TryParse(text, out var address) || address.AddressFamily != AddressFamily.InterNetwork ||
            !string.Equals(address.ToString(), text, StringComparison.Ordinal))
            throw new InvalidDataException("Для локального входа нужен явный локальный IPv4-адрес.");
        var bytes = address.GetAddressBytes();
        if (bytes[0] is 10 or 127 || bytes[0] == 172 && bytes[1] is >= 16 and <= 31 ||
            bytes[0] == 192 && bytes[1] == 168)
            return address;
        throw new InvalidDataException("Локальный вход принимает только адрес частной сети или loopback.");
    }
}
