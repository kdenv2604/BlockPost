using System.Globalization;
using System.Reflection;
using BlockPost;
using BlockPost.Administration;
using BlockPost.Exchange;
using BlockPost.Installation;
using BlockPost.Security;

try
{
    if (args is ["--version"])
    {
        Console.WriteLine(Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()!
            .InformationalVersion);
        return 0;
    }

    if (args is not (["init"] or ["init", "pq"] or ["serve"] or ["learning", "status" or "disable" or "fingerprints"] or
        ["learning", "enable" or "compare", _] or ["direction", "status"] or
        ["direction", "incoming" or "outgoing", "on" or "off"]))
    {
        Console.Error.WriteLine("Usage: BlockPost.Gateway.dll init [pq] | serve | --version | learning status | learning disable | learning enable <duration> | learning fingerprints | learning compare <peer.json>");
        Console.Error.WriteLine("       BlockPost.Gateway.dll direction status | direction <incoming|outgoing> <on|off>");
        return 2;
    }

    var settings = GatewayExchangeSettings.Load(RequiredAbsolutePath("BLOCKPOST_EXCHANGE_CONFIG"));
    // The backend address comes from the operator's configuration. A request can only
    // name the configured route, so the profile cannot be used as a general outbound proxy.
    if (settings.SocketPath is not { } socketPath || settings.HttpRoutes.Length != 0 ||
        settings.Wan is not null || settings.Pull is not null || settings.TcpRoutes.Length == 0 ||
        settings.TcpRoutes.Any(route => route is not { UpstreamHost: "127.0.0.1" or "::1" }))
        throw new InvalidDataException("An absolute socketPath and explicitly configured loopback TCP routes are required.");
    var windowsConfig = OperatingSystem.IsWindows() ? OptionalAbsolutePath("BLOCKPOST_WINDOWS_CONFIG") : null;
    var windowsSettings = windowsConfig is null ? null : GatewayWindowsSettings.Load(windowsConfig);
    var directPath = OptionalAbsolutePath("BLOCKPOST_DIRECT_CONFIG");
    var direct = directPath is null ? null : GatewayDirectSettings.Load(directPath);
    string helper = OptionalAbsolutePath("BLOCKPOST_QUIC_HELPER") ?? direct?.QuicHelper ?? GatewayPqChannel.DefaultHelper();
    var controlPath = GatewayDirectionControl.SocketPath(socketPath);
    if (args[0] == "direction")
    {
        Console.WriteLine(await GatewayDirectionControl.RequestAsync(controlPath, args[1],
            args.Length == 3 ? args[2] : null));
        return 0;
    }

    var keys = new GatewayPqIdentityStore(RequiredAbsolutePath("BLOCKPOST_VAULT_DB"), settings.SqliteLibrary,
        RequiredAbsolutePath("BLOCKPOST_VAULT_KEY_FILE"), RequiredSetting("BLOCKPOST_VAULT_SCOPE"));
    var stateDirectory = Path.GetDirectoryName(Path.GetFullPath(settings.DatabaseFile))!;
    var state = new GatewayState(stateDirectory, keys);
    var routes = new TcpRouteTable(settings.TcpRoutes);
    var httpRoutes = new HttpRouteTable([]);

    void ValidateInstallation(string directory, Guid installationId)
    {
        state.ValidateReadyState(directory, installationId);
        BlacklistStore.OpenExistingExternal(settings.DatabaseFile, settings.SqliteLibrary).OpenReplayStore(installationId);
    }

    if (args is ["init"] or ["init", "pq"])
    {
        // Provisioning is an explicit operator action. The service startup below only reads state.
        using var operation = state.LockProvisioning();
        using var identityTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(settings.UpstreamTimeoutSeconds));
        Task<GatewayPqIdentity> ProvisionIdentityAsync() =>
            keys.CreateOrLoadAsync(token => GatewayPqChannel.GeneratePrivateKeyAsync(helper, token), identityTimeout.Token);
        if (args.Length == 2)
        {
            // Старая установка подтверждается по карточке и журналу повторов. Её закрытый
            // ключ не читается. Новый допуск соседей откроет оператор после обновления узлов.
            var oldBlacklist = BlacklistStore.OpenExistingExternal(settings.DatabaseFile, settings.SqliteLibrary);
            var existing = state.Gate.OpenExisting((_, id) => oldBlacklist.OpenReplayStore(id));
            oldBlacklist.OpenLearningStore(existing).Disable();
            using var migrated = await ProvisionIdentityAsync();
        }
        else
        {
            var startup = state.Gate.GetStartupStatus(ValidateInstallation);
            if (startup.Mode == InstallationStartupMode.RecoveryRequired)
                throw new InstallationStateException(startup.Failure ?? InstallationFailure.StateValidationFailed,
                    "The installation requires recovery or explicit post-quantum identity initialization.");

            if (startup.Mode != InstallationStartupMode.Ready)
            {
                Guid? preparingId = null;
                try
                {
                    preparingId = startup.Mode == InstallationStartupMode.SetupRequired
                        ? state.Gate.PrepareNew()
                        : state.Gate.ResumeSetup();
                }
                catch (InstallationStateException error) when (error.Code == InstallationFailure.SetupIncomplete)
                {
                    // Данные уже готовы. Завершаем проверку карточки без замены ключей.
                }

                if (preparingId is { } id)
                {
                    using var provisioned = await ProvisionIdentityAsync();
                    BlacklistStore.OpenExternal(settings.DatabaseFile, settings.SqliteLibrary)
                        .OpenReplayStore(id, initialize: true);
                }
                state.Gate.CompleteSetup(ValidateInstallation);
            }
        }

        using var configured = keys.Load();
        Console.WriteLine($"BLOCKPOST_PEER_IDENTITY={await GatewayPqChannel.ReadPublicIdentityAsync(helper, configured, identityTimeout.Token)}");
        return 0;
    }

    var readyId = state.Gate.OpenExisting(ValidateInstallation);
    var blacklist = BlacklistStore.OpenExistingExternal(settings.DatabaseFile, settings.SqliteLibrary);
    var learning = blacklist.OpenLearningStore(readyId);
    var peers = new GatewayPeerStore(stateDirectory);
    if (args[0] == "learning")
    {
        if (args[1] is "fingerprints" or "compare")
        {
            using var identity = keys.Load();
            using var identityTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(settings.UpstreamTimeoutSeconds));
            string publicKey = await GatewayPqChannel.ReadPublicIdentityAsync(helper, identity, identityTimeout.Token);
            Console.WriteLine(args is ["learning", "compare", var peerFile]
                ? peers.Compare(publicKey, ReadPeerReport(peerFile))
                : peers.Report(publicKey));
            return 0;
        }

        var status = args switch
        {
            ["learning", "enable", var duration] => learning.Enable(ParseDuration(duration)),
            ["learning", "disable"] => learning.Disable(),
            _ => learning.ReadStatus()
        };
        Console.WriteLine(status.IsActive ? $"BLOCKPOST_LEARNING_ACTIVE expires={status.ExpiresAtUtc:O}" : "BLOCKPOST_LEARNING_DISABLED");
        return 0;
    }

    var trust = new GatewayTrustRegistry(settings.TrustFile, httpRoutes, routes, validateIdentity: GatewayPeerIdentity.Parse);
    using var directions = new GatewayDirectionControl(stateDirectory);
    var transportTimeout = TimeSpan.FromSeconds(settings.UpstreamTimeoutSeconds);
    GatewayPqIdentity LoadIdentity()
    {
        if (state.Gate.OpenExisting(ValidateInstallation) != readyId)
            throw new InvalidOperationException("The installation changed while the Gateway was running.");
        return keys.Load();
    }

    var tunnel = new GatewaySecureInbound(routes, trust, blacklist, learning, peers, LoadIdentity, helper, socketPath,
        state.OpenJournal, transportTimeout, settings.MaximumConcurrentTunnels, directions.EnterIncoming);
    var outboundPath = OptionalAbsolutePath("BLOCKPOST_OUTBOUND_CONFIG");
    var outbound = outboundPath is null ? null : new GatewayOutboundService(GatewayOutboundSettings.Load(outboundPath),
        socketPath, LoadIdentity, learning, peers, blacklist, settings.MaximumConcurrentTunnels, transportTimeout, helper,
        enterOutgoing: directions.EnterOutgoing);

    using var localHttp = new GatewayLocalHttp(socketPath);
    var builder = localHttp.CreateBuilder();
    builder.Logging.ClearProviders();
    if (OperatingSystem.IsWindows())
        builder.Services.AddWindowsService(options => options.ServiceName = "BlockPostGateway");
    await using var exchange = builder.Build();
    exchange.UseWebSockets();
    exchange.MapGet("/blockpost/v1/tunnel", (HttpContext context) =>
        tunnel.RunAsync(context, exchange.Lifetime.ApplicationStopping));
    await using var control = directions.BuildHost(controlPath);
    await exchange.StartAsync();
    await control.StartAsync();
    using var stopping = CancellationTokenSource.CreateLinkedTokenSource(exchange.Lifetime.ApplicationStopping);
    var transports = new List<Task>();
    try
    {
        if (direct is not null || windowsSettings is not null)
        {
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            transports.Add(GatewayDirectService.RunAsync(direct, windowsSettings, helper, socketPath, localHttp.SocketPath, tunnel,
                settings.MaximumConcurrentTunnels, transportTimeout, ready, stopping.Token));
            await ready.Task;
        }
        if (outbound is not null)
        {
            var task = outbound.RunAsync(stopping.Token);
            transports.Add(task);
            if (task.IsCompleted)
                await task;
        }
        Console.WriteLine("BLOCKPOST_GATEWAY_READY");
        var shutdown = exchange.WaitForShutdownAsync();
        var completed = await Task.WhenAny(transports.Append(shutdown));
        await completed;
    }
    finally
    {
        await stopping.CancelAsync();
        await Task.WhenAll(transports);
    }
    return 0;

}
catch (Exception error) when (error is not OutOfMemoryException)
{
    var stateCode = error switch
    {
        InstallationStateException installation => $" installationFailure={(int)installation.Code}",
        HttpRequestException { StatusCode: { } status } => $" status={(int)status}",
        _ => string.Empty
    };
    Console.Error.WriteLine($"BLOCKPOST_GATEWAY_FAILED type={error.GetType().Name} hresult=0x{error.HResult:X8}{stateCode}");
    return 1;
}

static string RequiredAbsolutePath(string name)
{
    string value = RequiredSetting(name);
    if (!Path.IsPathFullyQualified(value) || Path.EndsInDirectorySeparator(value))
        throw new ArgumentException($"An absolute file path is required in {name}.");

    return Path.GetFullPath(value);
}

static string? OptionalAbsolutePath(string name) =>
    Environment.GetEnvironmentVariable(name) is null ? null : RequiredAbsolutePath(name);

static string RequiredSetting(string name) =>
    Environment.GetEnvironmentVariable(name) is { } value && !string.IsNullOrWhiteSpace(value)
        ? value
        : throw new ArgumentException($"A value is required in {name}.");

static string ReadPeerReport(string path)
{
    using var file = File.OpenRead(path);
    var buffer = new byte[GatewayPeerStore.MaximumReportBytes + 1];
    int count = file.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
    if (count == buffer.Length)
        throw new InvalidDataException("The fingerprint report is too large.");
    return new System.Text.UTF8Encoding(false, true).GetString(buffer, 0, count);
}

static TimeSpan ParseDuration(string value)
{
    if (value.Length < 2 || !long.TryParse(value.AsSpan(0, value.Length - 1), NumberStyles.None,
            CultureInfo.InvariantCulture, out long amount) || amount <= 0)
        throw new FormatException("Specify a positive duration such as 30m, 2h or 3d.");
    return value[^1] switch
    {
        's' => TimeSpan.FromSeconds(amount),
        'm' => TimeSpan.FromMinutes(amount),
        'h' => TimeSpan.FromHours(amount),
        'd' => TimeSpan.FromDays(amount),
        _ => throw new FormatException("Use a duration suffix of s, m, h or d.")
    };
}
