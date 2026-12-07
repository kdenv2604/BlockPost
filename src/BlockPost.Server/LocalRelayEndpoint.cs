using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BlockPost.Audit;
using BlockPost.Exchange;
using Microsoft.AspNetCore.Http.Features;

internal sealed class LocalRelayEndpoint : IDisposable
{
    private const string RequestPrefix = "/relay/";
    private const int MaximumDeferredAttempts = 3;
    private static readonly TimeSpan PeerRetryDelay = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan PeerRetryLimit = TimeSpan.FromMinutes(5);
    private sealed record Peer(PullHttpExchange Exchange, string Authority, string Recipient, bool UsesZvkPath);
    private sealed record Route(string Origin, bool UsesZvkPath, Peer? Peer);
    private readonly Dictionary<string, Peer> peers = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Route> routes = new(StringComparer.OrdinalIgnoreCase);
    private readonly IPNetwork[] sources;
    private readonly Func<PullSpool> openSpool;
    private readonly Func<TimeSpan, CancellationToken, Task>? delayPeerRetry;
    private readonly HttpRouteTable? selfHttpRoutes;
    private readonly AstraUpstream? selfUpstream;
    private readonly TimeSpan upstreamTimeout;
    private readonly PullBodyLimits? defaultBodyLimits;

    public LocalRelayEndpoint(LocalRelaySettings settings, GatewayExchangeSettings exchange,
        Func<PullSpool> openSpool, Func<TimeSpan, CancellationToken, Task>? delayPeerRetry = null)
    {
        var selfRoutes = settings.SelfRoutes ?? [];
        if (settings.AllowedSources is not { Length: > 0 and <= 64 } ||
            settings.Peers is not { Length: <= 32 } ||
            settings.Routes is not { Length: <= 128 } || selfRoutes.Length > 128 ||
            (settings.Routes.Length == 0 && selfRoutes.Length == 0))
            throw new InvalidDataException("Укажите источники, узлы и маршруты локального входа.");

        sources = settings.AllowedSources.Select(LocalRelaySettings.ParseSource).ToArray();
        this.openSpool = openSpool;
        this.delayPeerRetry = delayPeerRetry;
        upstreamTimeout = TimeSpan.FromSeconds(exchange.UpstreamTimeoutSeconds);
        defaultBodyLimits = exchange.Pull?.DefaultBodyLimits;
        try
        {
            foreach (var peer in settings.Peers)
            {
                if (peer is null || !IsName(peer.Name) || peers.ContainsKey(peer.Name) ||
                    !Uri.TryCreate(peer.Endpoint, UriKind.Absolute, out var endpoint) ||
                    endpoint.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6) ||
                    endpoint.Port <= 0 ||
                    endpoint.AbsolutePath is not ("/blockpost/v1/exchange" or "/zvk"))
                    throw new InvalidDataException("Узел требует уникального имени и адреса защищённого обмена.");
                string host = endpoint.HostNameType == UriHostNameType.IPv6 ? endpoint.Host : endpoint.IdnHost;
                string authority = host + ":" + endpoint.Port.ToString(CultureInfo.InvariantCulture);
                byte[] signingSpki = Convert.FromBase64String(peer.SigningSpki);
                var transport = new PullHttpExchange(endpoint, signingSpki,
                    Convert.FromBase64String(peer.EncryptionSpki), ExchangeProtocol.GatewayRole,
                    exchange.MaximumEnvelopeBytes, TimeSpan.FromSeconds(exchange.MaximumLifetimeSeconds),
                    upstreamTimeout, peer.AllowHttp || settings.AllowHttpOnTestStand,
                    static (host, port, transferId, secret) => new PullUdpClient(host, port, transferId, secret),
                    peer.Ipv4Only, peer.GatewayConnectPort);
                peers.Add(peer.Name, new(transport, authority, CompactJose.GetKeyId(signingSpki),
                    endpoint.AbsolutePath == "/zvk"));
            }
            foreach (var route in settings.Routes)
            {
                if (route is null || string.IsNullOrEmpty(route.Peer) || !peers.TryGetValue(route.Peer, out var peer) ||
                    !Uri.TryCreate(route.Origin, UriKind.Absolute, out var origin) ||
                    origin.Scheme is not ("http" or "https") || origin.UserInfo.Length != 0 ||
                    !string.Equals(origin.GetLeftPart(UriPartial.Authority), route.Origin, StringComparison.Ordinal) ||
                    !routes.TryAdd(peer.Authority, new(route.Origin, peer.UsesZvkPath, peer)))
                    throw new InvalidDataException("Для каждого адреса BlockPost получателя нужен один точный HTTP(S) origin.");
            }
            if (selfRoutes.Length != 0)
            {
                var definitions = new Dictionary<string, HttpRouteDefinition>(StringComparer.Ordinal);
                foreach (var route in selfRoutes)
                {
                    if (route is null || !Uri.TryCreate(route.Endpoint, UriKind.Absolute, out var endpoint) ||
                        endpoint.Scheme is not ("http" or "https") || endpoint.UserInfo.Length != 0 ||
                        endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0 ||
                        endpoint.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6) ||
                        endpoint.Port <= 0 || endpoint.AbsolutePath is not ("/blockpost/v1/exchange" or "/zvk"))
                        throw new InvalidDataException("Самовызов требует явного собственного адреса BlockPost.");
                    string host = endpoint.HostNameType == UriHostNameType.IPv6 ? endpoint.Host : endpoint.IdnHost;
                    string authority = host + ":" + endpoint.Port.ToString(CultureInfo.InvariantCulture);
                    if (!routes.TryAdd(authority, new(route.Origin, endpoint.AbsolutePath == "/zvk", null)))
                        throw new InvalidDataException("Локальный и удалённый маршруты не могут использовать один адрес BlockPost.");

                    var definition = exchange.HttpRoutes.FirstOrDefault(item => item.Origin == route.Origin);
                    if (definition is null || !IsPrivateUpstream(definition.UpstreamHost) ||
                        !IsApplicationPath(definition.AllowedPath))
                        throw new InvalidDataException("Самовызов требует HTTP-маршрута с внутренним IP приложения и точным allowedPath.");
                    definitions.TryAdd(definition.Origin, definition);
                }
                selfHttpRoutes = new HttpRouteTable(definitions.Values);
                selfUpstream = new AstraUpstream(selfHttpRoutes, exchange.MaximumBodyBytes);
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public async Task SendAsync(HttpContext context, ServerSetup setup, Func<TransferLimits?> openTransferLimits,
        Func<bool>? isReady = null)
    {
        // Адрес приходит с отдельного сокета. На этом сокете доверенный nginx
        // заменяет X-Forwarded-For фактическим адресом TCP-соединения.
        var source = ConnectionSource.ObserveTrustedUnixProxy(context);
        var address = source.ForwardedIp;
        if (source.DirectIp is not null || address is null || !sources.Any(network => network.Contains(address)))
        {
            context.Response.StatusCode = StatusCodes.Status403Forbidden;
            return;
        }

        var request = context.Request;
        var rawTarget = context.Features.Get<IHttpRequestFeature>()?.RawTarget;
        if (!ExchangeProtocol.IsOriginFormTarget(rawTarget))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
        if (!rawTarget!.StartsWith(RequestPrefix, StringComparison.Ordinal))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        int start = RequestPrefix.Length;
        int end = rawTarget.IndexOfAny(['/', '?'], start);
        if (end <= start || rawTarget[end] != '/')
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        // Адрес из запроса служит только ключом в таблице. Сетевой адрес и ключи
        // удалённого шлюза берём из настроек. Путь и query оставляем без перекодирования.
        string recipient = rawTarget[start..end];
        if (!routes.TryGetValue(recipient, out var route) &&
            (!routes.TryGetValue(recipient + ":443", out route) || !route.UsesZvkPath))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        string target = rawTarget[end..];
        // /zvk обозначает адрес внешнего BlockPost и не относится к пути приложения.
        if (route.UsesZvkPath && target.StartsWith("/zvk/", StringComparison.Ordinal))
            target = target[4..];
        if (!ExchangeProtocol.IsOriginFormTarget(target) ||
            HttpMethods.IsConnect(request.Method) || HttpMethods.IsTrace(request.Method) ||
            request.Headers.ContainsKey("Upgrade"))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }
        if (route.Peer is not { } peer)
        {
            // Локальное приложение вызываем сразу. Иначе этот же шлюз принял бы
            // собственную передачу и отказал, пока занят её исходящий слот.
            if (!(isReady?.Invoke() ?? openTransferLimits() is not null))
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            else
                await SendToLocalAppAsync(context, route.Origin, target);
            return;
        }
        if (openTransferLimits() is not { } limits)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }
        TransferLimits.Slot? slot = null;
        CancellationTokenSource? retryDeadline = null;
        int deferredAttempts = 0;
        try
        {
            // До получения слота relay не читает тело и не открывает передачу на другом шлюзе.
            slot = await limits.AcquireAsync(peer.Recipient, context.RequestAborted);
            if (slot is null)
            {
                context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                return;
            }
            // Только закрытый relay после проверки источника и маршрута принимает поток без
            // продуктового потолка. Явная квота spool продолжает действовать при записи.
            if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                limit.MaxRequestBodySize = null;
            var headers = FilterHeaders(request.Headers.SelectMany(field => field.Value
                .OfType<string>().Select(value => new ExchangeHeader(field.Key, value))));
            using var keys = setup.Keys().Load();
            using var reply = await peer.Exchange.SendAsync(new(route.Origin, target, request.Method, headers),
                request.Body, request.ContentLength, openSpool(), keys.SigningKey, context.RequestAborted,
                maximumResponseBytes: null, waitForOfferRetry: WaitForOfferRetryAsync);
            await WriteReplyAsync(context, reply.StatusCode, reply.Headers, reply.Length, reply.OpenRead);
        }
        catch (BadHttpRequestException error) when (!context.Response.HasStarted)
        {
            context.Response.StatusCode = error.StatusCode;
        }
        catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
        {
            // Клиент закрыл запрос, в том числе пока тот стоял в очереди.
        }
        catch (Exception error) when (!context.Response.HasStarted &&
            error is IOException or UnauthorizedAccessException or CryptographicException)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        }
        finally
        {
            slot?.Dispose();
            retryDeadline?.Dispose();
        }

        async Task<CancellationToken?> WaitForOfferRetryAsync(CancellationToken cancellationToken)
        {
            if (deferredAttempts >= MaximumDeferredAttempts)
                return null;
            retryDeadline ??= CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (deferredAttempts == 0)
                retryDeadline.CancelAfter(PeerRetryLimit);
            try
            {
                // Таймер действует во время паузы, очереди и последующей попытки
                // открыть передачу. Успешно открытая передача живёт по своим срокам.
                slot = await limits.DeferAsync(slot!, peer.Recipient, PeerRetryDelay, retryDeadline.Token, delayPeerRetry);
                if (slot is null)
                    return null;
                deferredAttempts++;
                return retryDeadline.Token;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return null;
            }
        }
    }

    private async Task SendToLocalAppAsync(HttpContext context, string origin, string target)
    {
        if (!selfHttpRoutes!.TryResolve(origin, target, out var destination))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        var request = context.Request;
        var bodyLimits = destination.PullBodyLimits ?? defaultBodyLimits;
        var token = context.RequestAborted;
        bool requestStarted = false;
        try
        {
            if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                limit.MaxRequestBodySize = bodyLimits?.MaximumRequestBodyBytes;

            var spool = openSpool();
            var headers = FilterHeaders(request.Headers.SelectMany(field => field.Value
                .OfType<string>().Select(value => new ExchangeHeader(field.Key, value))));
            // Как и в межсерверном обмене, сначала принимаем тело в spool. Так
            // не передаём приложению часть запроса, который превышает лимит или оборвался.
            using var requestBody = await spool.CaptureAsync(request.Body, request.ContentLength, token,
                maximumLength: bodyLimits?.MaximumRequestBodyBytes);
            await using var stream = requestBody.OpenRead();
            using var message = selfUpstream!.Prepare(origin, target, request.Method, headers, stream, requestBody.Length);
            requestStarted = true;
            var reply = await selfUpstream.SendForPullAsync(message, spool, bodyLimits?.MaximumResponseBodyBytes,
                upstreamTimeout, cancellationToken: token);
            using var replyBody = reply.Body;
            await WriteReplyAsync(context, reply.StatusCode, reply.Headers, replyBody.Length, replyBody.OpenRead);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (BadHttpRequestException error) when (!requestStarted && !context.Response.HasStarted)
        {
            context.Response.StatusCode = error.StatusCode;
        }
        catch (PullLimitException error) when (!requestStarted && !context.Response.HasStarted)
        {
            context.Response.StatusCode = error is PullQuotaException
                ? StatusCodes.Status503ServiceUnavailable : StatusCodes.Status413PayloadTooLarge;
        }
        catch (InvalidDataException) when (!requestStarted && !context.Response.HasStarted)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
        }
        catch (Exception error) when (!context.Response.HasStarted &&
            error is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException
                or CryptographicException or OperationCanceledException)
        {
            context.Response.Clear();
            context.Response.StatusCode = requestStarted
                ? StatusCodes.Status502BadGateway : StatusCodes.Status503ServiceUnavailable;
            if (requestStarted)
                await context.Response.WriteAsync("Результат запроса неизвестен.", token);
        }
    }

    private static async Task WriteReplyAsync(HttpContext context, int statusCode, ExchangeHeader[] headers,
        long length, Func<Stream> openBody)
    {
        context.Response.StatusCode = statusCode;
        foreach (var header in FilterHeaders(headers))
            context.Response.Headers.Append(header.Name, header.Value);
        if (!HttpMethods.IsHead(context.Request.Method) && statusCode is not (204 or 205 or 304))
        {
            context.Response.ContentLength = length;
            await using var body = openBody();
            await body.CopyToAsync(context.Response.Body, context.RequestAborted);
        }
    }

    private static bool IsPrivateUpstream(string host)
    {
        // Имя для выбора маршрута не участвует в сетевом подключении. Числовой
        // адрес приложения исключает подмену назначения через DNS.
        if (!IPAddress.TryParse(host, out var address) || address.IsIPv4MappedToIPv6 ||
            (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0))
            return false;
        if (IPAddress.IsLoopback(address))
            return true;
        var bytes = address.GetAddressBytes();
        return address.AddressFamily == AddressFamily.InterNetworkV6 ? (bytes[0] & 0xfe) == 0xfc :
            bytes[0] == 10 || bytes[0] == 172 && bytes[1] is >= 16 and <= 31 || bytes[0] == 192 && bytes[1] == 168;
    }

    private static bool IsApplicationPath(string? path)
    {
        if (path is null || !path.StartsWith('/') || path.IndexOfAny(['%', '\\']) >= 0 ||
            path.Split('/').Any(part => part is "." or ".."))
            return false;
        return !new[] { "/relay", "/blockpost", "/admin", "/zvk" }.Any(prefix =>
            path.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase));
    }

    public void Dispose()
    {
        selfUpstream?.Dispose();
        foreach (var peer in peers.Values)
            peer.Exchange.Dispose();
    }

    private static bool IsName(string? value) =>
        value is { Length: > 0 and <= 40 } && value[0] is >= 'a' and <= 'z' &&
        value.All(character => character is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-');

    internal static ExchangeHeader[] FilterHeaders(IEnumerable<ExchangeHeader> headers)
    {
        var fields = headers.ToArray();
        var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authentication-Info",
            "Proxy-Authorization", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding",
            "Upgrade", "Host", "Content-Length", "Expect", "Forwarded", "X-Real-IP"
        };
        foreach (var field in fields)
        {
            if (field.Name.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                excluded.UnionWith(field.Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries));
        }
        return fields.Where(field => !excluded.Contains(field.Name) &&
            !field.Name.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase)).ToArray();
    }
}
