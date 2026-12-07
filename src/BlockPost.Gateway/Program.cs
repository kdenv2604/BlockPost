using System.Globalization;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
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

    if (args is not (["init"] or ["serve"] or ["learning", "status" or "disable" or "fingerprints"] or
        ["learning", "enable" or "compare", _] or ["direction", "status"] or
        ["direction", "incoming" or "outgoing", "on" or "off"]))
    {
        Console.Error.WriteLine("Usage: BlockPost.Gateway.dll init | serve | --version | learning status | learning disable | learning enable <duration> | learning fingerprints | learning compare <peer.json>");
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
    if (args is ["serve"] && OperatingSystem.IsWindows() && windowsSettings is null)
        throw new InvalidDataException("Set BLOCKPOST_WINDOWS_CONFIG to the Windows TLS listener configuration.");
    var controlPath = GatewayDirectionControl.SocketPath(socketPath);
    if (args[0] == "direction")
    {
        Console.WriteLine(await GatewayDirectionControl.RequestAsync(controlPath, args[1],
            args.Length == 3 ? args[2] : null));
        return 0;
    }

    var keys = new GatewaySigningIdentityStore(RequiredAbsolutePath("BLOCKPOST_VAULT_DB"), settings.SqliteLibrary,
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

    if (args is ["init"])
    {
        // Provisioning is an explicit operator action. The service startup below only reads state.
        using var operation = state.LockProvisioning();
        var startup = state.Gate.GetStartupStatus(ValidateInstallation);
        if (startup.Mode == InstallationStartupMode.RecoveryRequired)
            throw new InstallationStateException(startup.Failure ?? InstallationFailure.StateValidationFailed,
                "The installation requires recovery.");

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
                // The data record is already ready. Finish validating the host record without replacing keys.
            }

            if (preparingId is { } id)
            {
                using var provisioned = keys.CreateOrLoad();
                BlacklistStore.OpenExternal(settings.DatabaseFile, settings.SqliteLibrary)
                    .OpenReplayStore(id, initialize: true);
            }
            state.Gate.CompleteSetup(ValidateInstallation);
        }

        using var configured = keys.Load();
        Console.WriteLine($"BLOCKPOST_SIGNING_SPKI={Convert.ToBase64String(configured.ExportSubjectPublicKeyInfo())}");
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
            using var signing = keys.Load();
            string publicKey = Convert.ToBase64String(signing.ExportSubjectPublicKeyInfo());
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

    var trust = new GatewayTrustRegistry(settings.TrustFile, httpRoutes, routes, learning: learning);
    using var directions = new GatewayDirectionControl(stateDirectory);
    var transportTimeout = TimeSpan.FromSeconds(settings.UpstreamTimeoutSeconds);
    X509Certificate2 CreateIdentityCertificate()
    {
        if (state.Gate.OpenExisting(ValidateInstallation) != readyId)
            throw new InvalidOperationException("The installation changed while the Gateway was running.");
        using var signing = keys.Load();
        return GatewayTlsChannel.CreateCertificate(signing);
    }

    var tunnel = new GatewaySecureInbound(routes, trust, blacklist, learning, peers, CreateIdentityCertificate, state.OpenJournal,
        transportTimeout, settings.MaximumConcurrentTunnels, directions.EnterIncoming);
    var directPath = OptionalAbsolutePath("BLOCKPOST_DIRECT_CONFIG");
    var direct = directPath is null ? null : GatewayDirectSettings.Load(directPath);
    var outboundPath = OptionalAbsolutePath("BLOCKPOST_OUTBOUND_CONFIG");
    var outbound = outboundPath is null ? null : new GatewayOutboundService(GatewayOutboundSettings.Load(outboundPath),
        stateDirectory, CreateIdentityCertificate, learning, peers, blacklist,
        settings.MaximumConcurrentTunnels, transportTimeout, OptionalAbsolutePath("BLOCKPOST_QUIC_HELPER") ?? direct?.QuicHelper,
        enterOutgoing: directions.EnterOutgoing);

    using var windowsHost = windowsSettings is null ? null : new GatewayWindowsHost(windowsSettings);
    var builder = windowsHost?.CreateExchangeBuilder() ?? LocalAdministrationHost.CreateBuilder(socketPath);
    builder.Logging.ClearProviders();
    if (windowsHost is not null)
        builder.Services.AddWindowsService(options => options.ServiceName = "BlockPostGateway");
    await using var exchange = builder.Build();
    exchange.UseWebSockets();
    exchange.MapGet("/blockpost/v1/tunnel", RunTunnelAsync);
    if (windowsHost is not null)
        exchange.MapFallback("{**path}", GatewayWindowsHost.WriteForbiddenAsync);
    await using var control = directions.BuildHost(controlPath);
    await exchange.StartAsync();
    await control.StartAsync();
    using var stopping = CancellationTokenSource.CreateLinkedTokenSource(exchange.Lifetime.ApplicationStopping);
    var transports = new List<Task>();
    try
    {
        if (direct is not null)
        {
            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            transports.Add(GatewayDirectService.RunAsync(direct, socketPath, tunnel,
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

    Task RunTunnelAsync(HttpContext context)
    {
        if (windowsHost is null || context.WebSockets.IsWebSocketRequest)
            return tunnel.RunAsync(context);
        return GatewayWindowsHost.WriteForbiddenAsync(context);
    }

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
