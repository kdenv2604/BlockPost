using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using BlockPost;
using BlockPost.Administration;
using BlockPost.Exchange;
using BlockPost.Installation;
using Microsoft.AspNetCore.Server.Kestrel.Core;

try
{
    if (args is ["--version"])
    {
        Console.WriteLine(ServerSetup.Version);
        return 0;
    }
    if (args is ["serve-relay-ingress"])
    {
        await LocalRelayIngress.RunAsync(RequiredSetting("BLOCKPOST_LOCAL_RELAY_INGRESS_CONFIG"));
        return 0;
    }
    if (args is not (["init"] or ["serve"] or ["finish"] or ["prepare-exchange"]))
    {
        Console.Error.WriteLine("Команды BlockPost: init, prepare-exchange, serve, serve-relay-ingress, finish.");
        return 2;
    }

    var setup = new ServerSetup(RequiredSetting("BLOCKPOST_CARD_DIR"), RequiredSetting("BLOCKPOST_DATA_DIR"),
        RequiredSetting("BLOCKPOST_CREDENTIAL_KEY_FILE"), RequiredSetting("BLOCKPOST_JOURNAL_DIR"));
    string? exchangeConfigPath = Environment.GetEnvironmentVariable("BLOCKPOST_EXCHANGE_CONFIG");
    var exchangeConfig = string.IsNullOrWhiteSpace(exchangeConfigPath) ? null : GatewayExchangeSettings.Load(exchangeConfigPath);
    void ValidateInstalledState(string directory, Guid id)
    {
        setup.ValidateReadyState(directory, id);
        if (exchangeConfig is not null)
        {
            ValidateExchangeConfiguration(exchangeConfig);
            OpenExchangeDatabase(exchangeConfig, create: false).OpenReplayStore(id);
        }
    }

    if (args[0] == "init")
    {
        if (!setup.InitializeFromConsole(ValidateInstalledState))
            return 0;
        if (exchangeConfig is null)
        {
            Console.WriteLine("Чтобы включить обмен, подключите настройки маршрутов и реестр доверия, затем повторите init.");
            return 0;
        }

        ValidateExchangeConfiguration(exchangeConfig);
        Console.WriteLine($"Проверены реестр доверия и маршруты: HTTP — {exchangeConfig.HttpRoutes.Length}, TCP — {exchangeConfig.TcpRoutes.Length}.");
        Console.WriteLine("Режим обучения включается вручную в админке.");
        if (!ServerSetup.ConfirmExchangeActivation())
            return 0;

        Guid? configuringId = null;
        try { configuringId = setup.Gate.GetConfiguringInstallationId(); }
        catch (InstallationStateException error) when (error.Code == InstallationFailure.SetupIncomplete)
        {
            // Если том уже готов, существующая база обязательна и будет проверена перед записью карточки.
        }
        if (configuringId is { } id)
            OpenExchangeDatabase(exchangeConfig, create: true).OpenReplayStore(id, initialize: true);
        setup.Gate.CompleteSetup(ValidateInstalledState);
        Console.WriteLine("Защищённый обмен включён.");
        return 0;
    }
    if (args[0] == "prepare-exchange")
    {
        if (exchangeConfig is null)
            throw new InvalidOperationException("Укажите BLOCKPOST_EXCHANGE_CONFIG.");
        ValidateExchangeConfiguration(exchangeConfig);
        var id = setup.Gate.GetConfiguringInstallationId();
        OpenExchangeDatabase(exchangeConfig, create: true).OpenReplayStore(id, initialize: true);
        Console.WriteLine("База блэклиста и защиты от повторов привязана к установке BlockPost.");
        return 0;
    }
    if (args[0] == "finish")
    {
        if (exchangeConfig is null)
            throw new InvalidOperationException("Подключите настройки обмена и запустите мастер init.");
        setup.Gate.CompleteSetup(ValidateInstalledState);
        Console.WriteLine("Первичная настройка BlockPost завершена.");
        return 0;
    }

    var adminSocket = RequiredSetting("BLOCKPOST_ADMIN_SOCKET");
    var relayConfigPath = Environment.GetEnvironmentVariable("BLOCKPOST_LOCAL_RELAY_CONFIG");
    var relayConfig = relayConfigPath is null ? null : LocalRelaySettings.Load(relayConfigPath);
    if (relayConfig is not null)
    {
        if (exchangeConfig?.SocketPath is null && exchangeConfig?.Wan is null && exchangeConfig?.TunnelHttpPort is null)
            throw new InvalidOperationException("Для локального входа настройте защищённый обмен.");
        relayConfig.RequireSeparateSocket(adminSocket, exchangeConfig?.SocketPath);
    }
    var builder = LocalAdministrationHost.CreateBuilder(adminSocket);
    var loginLimit = IntegerSetting("BLOCKPOST_ADMIN_LOGIN_LIMIT", 1, int.MaxValue);
    var sessionMinutes = IntegerSetting("BLOCKPOST_ADMIN_SESSION_MINUTES", 1, 1440);
    AdminPages.Configure(builder, setup, loginLimit, TimeSpan.FromMinutes(sessionMinutes));
    await using var app = builder.Build();
    LocalAdministrationHost.RequireLocalBrowser(app, IntegerSetting("BLOCKPOST_ADMIN_PORT", 1, 65535));
    if (exchangeConfig is null)
    {
        AdminPages.Map(app, setup, ValidateInstalledState);
        await app.StartAsync();
        await app.WaitForShutdownAsync();
        return 0;
    }
    if (exchangeConfig.SocketPath is { } exchangeSocket && Path.GetFullPath(adminSocket) == Path.GetFullPath(exchangeSocket))
        throw new InvalidOperationException("Админка и защищённый обмен должны иметь отдельные Unix-сокеты.");

    var wanConfig = exchangeConfig.Wan;
    wanConfig?.RequireSeparateSocket(adminSocket, relayConfig?.SocketPath);
    var wanKeyIds = wanConfig?.ReadSigningKeyIds();
    var wanUdpBind = wanConfig?.ReadUdpEndpoint();
    PullUdpServer? wanUdp = null;

    var httpRoutes = new HttpRouteTable(exchangeConfig.HttpRoutes);
    var tcpRoutes = new TcpRouteTable(exchangeConfig.TcpRoutes);
    using var upstream = new AstraUpstream(httpRoutes, exchangeConfig.MaximumBodyBytes);
    var pullSettings = exchangeConfig.Pull;
    int maximumConcurrentTransfers = pullSettings?.MaximumConcurrentTransfers ?? TransferLimits.DefaultMaximum;
    int maximumQueuedTransfers = pullSettings?.MaximumQueuedTransfers ?? TransferLimits.DefaultQueueMaximum;
    int transferIdleSeconds = pullSettings?.IdleSeconds ?? Math.Max(60, exchangeConfig.MaximumLifetimeSeconds);
    bool supportsPullTransfers = exchangeConfig.MaximumEnvelopeBytes >= PullExchangeProtocol.RequiredEnvelopeBytes;
    if (relayConfig is { Routes.Length: > 0 } && !supportsPullTransfers)
        throw new InvalidDataException("Для локального входа нужен конверт размером не менее 2 МиБ.");
    PullSpool? spool = null;
    PullSpool OpenPullSpool() => LazyInitializer.EnsureInitialized(ref spool, () =>
        new PullSpool(Path.Combine(RequiredSetting("BLOCKPOST_DATA_DIR"), "pull-spool"), pullSettings?.MaximumSpoolBytes));
    ExchangeEndpoints? endpoints = null;
    bool endpointsInitialized = false;
    object? endpointInitGate = null;
    ExchangeEndpoints? TryGetEndpoints()
    {
        if (setup.Gate.GetStartupStatus(setup.ValidateReadyState).Mode != InstallationStartupMode.Ready)
            return null;
        try
        {
            // Ошибка чтения внешней базы или реестра не должна пережить их восстановление.
            return LazyInitializer.EnsureInitialized(ref endpoints, ref endpointsInitialized, ref endpointInitGate, () =>
            {
                var id = setup.Gate.OpenExisting(setup.ValidateReadyState);
                var blacklist = OpenExchangeDatabase(exchangeConfig, create: false);
                var learning = blacklist.OpenLearningStore(id);
                var transferLimits = supportsPullTransfers
                    ? new TransferLimits(blacklist.OpenTransferLimitStore(id), maximumConcurrentTransfers, maximumQueuedTransfers)
                    : null;
                var trust = new GatewayTrustRegistry(exchangeConfig.TrustFile, httpRoutes, tcpRoutes,
                    blacklist.OpenManualTrustStore(id), learning);
                var replay = blacklist.OpenReplayStore(id);
                var jose = new CompactJose(exchangeConfig.MaximumEnvelopeBytes);
                var timeout = TimeSpan.FromSeconds(exchangeConfig.UpstreamTimeoutSeconds);
                var http = new GatewayExchangeEndpoint(setup, trust, blacklist, replay, upstream, new ExchangeProtocol(jose),
                    id, exchangeConfig.MaximumEnvelopeBytes, exchangeConfig.MaximumLifetimeSeconds,
                    exchangeConfig.AllowedClockSkewSeconds, timeout, learning, transferLimits);
                var tcp = new GatewayTunnelEndpoint(setup, trust, blacklist, replay, tcpRoutes, new TunnelProtocol(jose),
                    id, exchangeConfig.MaximumTunnelHandshakeBytes, exchangeConfig.MaximumLifetimeSeconds,
                    exchangeConfig.AllowedClockSkewSeconds, timeout, exchangeConfig.MaximumConcurrentTunnels, learning);
                var introduction = new GatewayIntroductionEndpoint(setup, blacklist, learning, trust.HasExplicitTrust, id,
                    exchangeConfig.MaximumLifetimeSeconds, exchangeConfig.AllowedClockSkewSeconds, timeout);
                var pull = transferLimits is null ? null :
                    new GatewayPullEndpoint(setup, trust, blacklist, replay, upstream, OpenPullSpool(),
                        transferLimits, TimeSpan.FromSeconds(transferIdleSeconds), id, exchangeConfig, learning);
                return new ExchangeEndpoints(http, tcp, introduction, trust, learning, blacklist, pull, transferLimits);
            });
        }
        catch (Exception error) when (IsConfigurationFailure(error)) { return null; }
    }

    AdminPages.Map(app, setup, ValidateInstalledState, () => TryGetEndpoints()?.Learning,
        supportsPullTransfers ? () => TryGetEndpoints()?.TransferLimits : null);
    ManualTrustPages.Map(app, exchangeConfig, () => TryGetEndpoints()?.Trust);
    ClientProfilePages.Map(app, setup, exchangeConfig, () => TryGetEndpoints() is not null);
    app.MapBlockPostBlacklist(_ => TryGetEndpoints()?.Blacklist);

    // Внешний вход, локальный обмен, админка и /relay обслуживаются отдельными сокетами.
    await using var exchange = exchangeConfig.SocketPath is { } socket
        ? LocalAdministrationHost.CreateBuilder(socket).Build()
        : exchangeConfig.TunnelHttpPort is int tunnelPort
            ? CreateTcpExchangeBuilder(IPAddress.Loopback, tunnelPort).Build()
            : exchangeConfig.TestHttpPort is int testPort
                ? CreateTcpExchangeBuilder(IPAddress.Any, testPort).Build()
                : null;
    if (exchange is not null && exchangeConfig.AllowedPeerIp is { } peerAddress)
    {
        var allowedPeer = IPAddress.Parse(peerAddress);
        exchange.Use(async (context, next) =>
        {
            var peer = context.Connection.RemoteIpAddress;
            if (peer?.IsIPv4MappedToIPv6 == true)
                peer = peer.MapToIPv4();
            if (!allowedPeer.Equals(peer))
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }
            await next(context);
        });
    }
    async Task<IResult> ReceiveExchangeAsync(HttpContext context, IReadOnlySet<string>? allowedWanKeys)
    {
        // Части используют уже открытое состояние передачи. Полную проверку установки
        // с загрузкой закрытых ключей выполняет открытие, а не каждый симметричный кадр.
        if (string.Equals(context.Request.ContentType, PullExchangeProtocol.FrameMediaType, StringComparison.OrdinalIgnoreCase))
            return Volatile.Read(ref endpoints)?.Pull is { } existing
                ? await existing.ExchangeAsync(context, allowedWanKeys) : Results.StatusCode(StatusCodes.Status410Gone);
        if (TryGetEndpoints() is not { } ready)
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        if (string.Equals(context.Request.ContentType, PullExchangeProtocol.OfferMediaType, StringComparison.OrdinalIgnoreCase))
        {
            int? udpPort = allowedWanKeys is not null && Volatile.Read(ref wanUdp) is { Completion.IsCompleted: false } activeUdp
                ? activeUdp.LocalEndpoint.Port : null;
            return ready.Pull is { } pull ? await pull.ExchangeAsync(context, allowedWanKeys, udpPort) :
                Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
        }
        return await ready.Http.Exchange(context, allowedWanKeys);
    }

    void MapEncryptedIngress(WebApplication listener, IReadOnlySet<string>? allowedWanKeys)
    {
        Func<HttpContext, Task<IResult>> handler = context => ReceiveExchangeAsync(context, allowedWanKeys);
        listener.MapPost("/blockpost/v1/exchange", handler);
    }

    if (exchange is not null)
        MapEncryptedIngress(exchange, null);
    await using var wan = wanConfig is null ? null : LocalAdministrationHost.CreateBuilder(wanConfig.SocketPath).Build();
    if (wan is not null && wanKeyIds is not null)
        MapEncryptedIngress(wan, wanKeyIds);
    if (exchange is not null && exchangeConfig.TunnelHttpPort is null)
    {
        exchange.MapPost(PeerIntroductionProtocol.Path, async (HttpContext context) =>
        {
            if (TryGetEndpoints() is not { } ready)
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            return await ready.Introduction.IntroduceAsync(context);
        });
        if (exchangeConfig.TcpRoutes.Length != 0)
        {
            exchange.UseWebSockets();
            exchange.MapGet("/blockpost/v1/tunnel", async (HttpContext context) =>
            {
                if (TryGetEndpoints() is not { } ready)
                {
                    context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                    return;
                }
                await ready.Tcp.RunAsync(context);
            });
        }
    }
    using var relayEndpoint = relayConfig is null ? null : new LocalRelayEndpoint(relayConfig, exchangeConfig, OpenPullSpool);
    await using var relay = relayConfig is null ? null : CreateLocalRelayBuilder(relayConfig.SocketPath).Build();
    if (relay is not null && relayEndpoint is not null)
        relay.Run(context => relayEndpoint.SendAsync(context, setup, () => TryGetEndpoints()?.TransferLimits,
            () => setup.Gate.GetStartupStatus(setup.ValidateReadyState).Mode == InstallationStartupMode.Ready));

    await app.StartAsync();
    try
    {
        if (exchange is not null)
            await exchange.StartAsync();
        if (wan is not null)
        {
            if (supportsPullTransfers && wanUdpBind is not null && wanKeyIds is { } udpKeys)
            {
                try
                {
                    // Сокет принимает только кадры уже открытых HTTPS-сессий. Ошибка bind
                    // оставляет тот же HTTPS-вход без UDP-порта в подписанном предложении.
                    Volatile.Write(ref wanUdp, new PullUdpServer(wanUdpBind,
                        id => Volatile.Read(ref endpoints)?.Pull?.TryCopyUdpSecret(id, udpKeys),
                        (frame, remote, token) => Volatile.Read(ref endpoints)?.Pull?.DispatchUdpAsync(frame, remote, token, udpKeys)
                            ?? Task.FromResult<byte[]?>(null),
                        id => Volatile.Read(ref endpoints)?.Pull?.IsUdpAdmitted(id, udpKeys) == true,
                        id => Volatile.Read(ref endpoints)?.Pull?.ObserveUdpProgress(id, udpKeys) == true));
                }
                catch (Exception error) when (error is SocketException or PlatformNotSupportedException)
                {
                    Console.Error.WriteLine($"BlockPost: UDP-вход недоступен, внешний обмен продолжает работу по HTTPS ({error.Message}).");
                }
            }
            await wan.StartAsync();
        }
        if (relay is not null)
            await relay.StartAsync();
        await app.WaitForShutdownAsync();
    }
    finally
    {
        var udp = Interlocked.Exchange(ref wanUdp, null);
        try
        {
            if (relay is not null)
                await relay.StopAsync();
            if (wan is not null)
                await wan.StopAsync();
            if (exchange is not null)
                await exchange.StopAsync();
        }
        finally
        {
            try
            {
                if (udp is not null)
                    await udp.DisposeAsync();
            }
            finally { endpoints?.Pull?.Dispose(); }
        }
    }
    return 0;
}
catch (Exception exception) when (IsConfigurationFailure(exception))
{
    Console.Error.WriteLine($"BlockPost: {exception.Message}");
    return 1;
}

static bool IsConfigurationFailure(Exception error) => error is IOException or InvalidDataException or UnauthorizedAccessException
    or InvalidOperationException or System.Text.Json.JsonException or ArgumentException or FormatException or PlatformNotSupportedException
    or System.Security.Cryptography.CryptographicException or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException;

static string RequiredSetting(string name) => Environment.GetEnvironmentVariable(name) is { } value &&
    !string.IsNullOrWhiteSpace(value) ? value : throw new InvalidOperationException($"Укажите {name}.");

static int IntegerSetting(string name, int min, int max) =>
    int.TryParse(RequiredSetting(name), NumberStyles.None, CultureInfo.InvariantCulture, out int value) &&
    value >= min && value <= max ? value : throw new InvalidOperationException($"Проверьте значение {name}.");

static BlacklistStore OpenExchangeDatabase(GatewayExchangeSettings config, bool create) =>
    create ? BlacklistStore.OpenExternal(config.DatabaseFile, config.SqliteLibrary)
        : BlacklistStore.OpenExistingExternal(config.DatabaseFile, config.SqliteLibrary);

static void ValidateExchangeConfiguration(GatewayExchangeSettings config)
{
    if (config.SocketPath is { } socket && Environment.GetEnvironmentVariable("BLOCKPOST_ADMIN_SOCKET") is { } adminSocket &&
        Path.GetFullPath(adminSocket) == Path.GetFullPath(socket))
        throw new InvalidOperationException("Админка и защищённый обмен должны иметь отдельные Unix-сокеты.");
    config.Wan?.RequireSeparateSocket(Environment.GetEnvironmentVariable("BLOCKPOST_ADMIN_SOCKET"));
    _ = config.Wan?.ReadSigningKeyIds();
    var httpRoutes = new HttpRouteTable(config.HttpRoutes);
    var tcpRoutes = new TcpRouteTable(config.TcpRoutes);
    _ = new GatewayTrustRegistry(config.TrustFile, httpRoutes, tcpRoutes);
}

static WebApplicationBuilder CreateTcpExchangeBuilder(IPAddress address, int port)
{
    var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
    builder.WebHost.PreferHostingUrls(false);
    builder.WebHost.ConfigureKestrel(options =>
    {
        options.Configure(new ConfigurationBuilder().Build(), reloadOnChange: false);
        options.AddServerHeader = false;
        options.Listen(address, port, listener => listener.Protocols = HttpProtocols.Http1);
    });
    return builder;
}

static WebApplicationBuilder CreateLocalRelayBuilder(string socketPath)
{
    var builder = LocalAdministrationHost.CreateBuilder(socketPath);
    builder.WebHost.ConfigureKestrel(options =>
    {
        options.RequestHeaderEncodingSelector = static _ => Encoding.Latin1;
        options.ResponseHeaderEncodingSelector = static _ => Encoding.Latin1;
    });
    return builder;
}

internal sealed record ExchangeEndpoints(GatewayExchangeEndpoint Http, GatewayTunnelEndpoint Tcp,
    GatewayIntroductionEndpoint Introduction, GatewayTrustRegistry Trust, LearningStore Learning, BlacklistStore Blacklist,
    GatewayPullEndpoint? Pull, TransferLimits? TransferLimits);
