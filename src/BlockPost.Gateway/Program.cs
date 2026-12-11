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

    if (args is not (["init"] or ["init", "pq"] or ["serve"] or
        ["learning", "status" or "disable" or "fingerprints" or "pending"] or
        ["learning", "enable", _, "--from", _] or ["learning", "compare" or "approve" or "reject", _] or
        ["identity", "status"] or ["identity", "status", "incoming" or "outgoing"] or
        ["identity", "init-root" or "rotate", "incoming" or "outgoing", "--not-after", _] or
        ["peer", "list"] or ["peer", "revoke", _] or ["peer", "min-serial", _, _] or
        ["direction", "status"] or
        ["direction", "incoming" or "outgoing", "on" or "off"]))
    {
        Console.Error.WriteLine("Usage: BlockPost.Gateway.dll init [pq] | serve | --version");
        Console.Error.WriteLine("       BlockPost.Gateway.dll learning enable <duration> --from <IP|CIDR>[,<IP|CIDR>...] | learning <status|disable|fingerprints|pending>");
        Console.Error.WriteLine("       BlockPost.Gateway.dll learning compare <peer.json> | learning <approve|reject> <SHA384:fingerprint>");
        Console.Error.WriteLine("       BlockPost.Gateway.dll identity status [incoming|outgoing]");
        Console.Error.WriteLine("       BlockPost.Gateway.dll identity <init-root|rotate> <incoming|outgoing> --not-after <UTC timestamp>");
        Console.Error.WriteLine("       BlockPost.Gateway.dll peer list | peer revoke <fingerprint> | peer min-serial <root-fingerprint> <serial>");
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

    string vaultPath = RequiredAbsolutePath("BLOCKPOST_VAULT_DB");
    string vaultKey = RequiredAbsolutePath("BLOCKPOST_VAULT_KEY_FILE");
    string vaultScope = RequiredSetting("BLOCKPOST_VAULT_SCOPE");
    var incomingKeys = new GatewayPqIdentityStore(vaultPath, settings.SqliteLibrary, vaultKey, vaultScope, "incoming");
    var outgoingKeys = new GatewayPqIdentityStore(vaultPath, settings.SqliteLibrary, vaultKey, vaultScope, "outgoing");
    var stateDirectory = Path.GetDirectoryName(Path.GetFullPath(settings.DatabaseFile))!;
    var state = new GatewayState(stateDirectory, incomingKeys, outgoingKeys);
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
        async Task ProvisionIdentitiesAsync()
        {
            using var incoming = await incomingKeys.CreateOrLoadAsync(
                token => GatewayPqChannel.GeneratePrivateKeyAsync(helper, token), identityTimeout.Token);
            using var outgoing = await outgoingKeys.CreateOrLoadAsync(
                token => GatewayPqChannel.GeneratePrivateKeyAsync(helper, token), identityTimeout.Token);
        }
        if (args.Length == 2)
        {
            // Старая установка подтверждается по карточке и журналу повторов. Её закрытый
            // ключ не читается. Новый допуск соседей откроет оператор после обновления узлов.
            var oldBlacklist = BlacklistStore.OpenExistingExternal(settings.DatabaseFile, settings.SqliteLibrary);
            var existing = state.Gate.OpenExisting((_, id) => oldBlacklist.OpenReplayStore(id));
            oldBlacklist.OpenLearningStore(existing).Disable();
            var oldLearning = new GatewayLearningStore(settings.DatabaseFile, existing);
            oldLearning.Initialize();
            oldLearning.Disable();
            await ProvisionIdentitiesAsync();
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
                    await ProvisionIdentitiesAsync();
                    BlacklistStore.OpenExternal(settings.DatabaseFile, settings.SqliteLibrary)
                        .OpenReplayStore(id, initialize: true);
                }
                state.Gate.CompleteSetup(ValidateInstallation);
            }
        }

        var (incomingIdentity, outgoingIdentity) = await ReadAdvertisedIdentitiesAsync(identityTimeout.Token);
        Console.WriteLine($"BLOCKPOST_INCOMING_PEER_IDENTITY={incomingIdentity}");
        Console.WriteLine($"BLOCKPOST_OUTGOING_PEER_IDENTITY={outgoingIdentity}");
        return 0;
    }

    var readyId = state.Gate.OpenExisting(ValidateInstallation);
    _ = BlacklistStore.OpenExistingExternal(settings.DatabaseFile, settings.SqliteLibrary);
    var learning = new GatewayLearningStore(settings.DatabaseFile, readyId);
    learning.Initialize();
    var peerPolicy = new GatewayPeerPolicy(settings.DatabaseFile, readyId);
    peerPolicy.Initialize();
    if (args is ["identity", "status"] or ["identity", "status", "incoming" or "outgoing"])
    {
        var now = DateTimeOffset.UtcNow;
        if (args.Length == 2 || args[2] == "incoming")
            PrintIdentityStatus("incoming", incomingKeys, settings, now);
        if (args.Length == 2 || args[2] == "outgoing")
            PrintIdentityStatus("outgoing", outgoingKeys, settings, now);
        return 0;
    }
    if (args is ["identity", var operationName, var direction, "--not-after", var notAfterText])
    {
        if (!DateTimeOffset.TryParseExact(notAfterText, "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal, out var notAfter))
            throw new FormatException("Укажите срок в UTC в формате yyyy-MM-ddTHH:mm:ssZ.");
        var now = DateTimeOffset.UtcNow;
        var latestExpiry = now.AddDays(settings.IdentityLifetimeDays);
        if (notAfter <= now || notAfter > latestExpiry)
            throw new ArgumentOutOfRangeException(nameof(notAfter),
                $"Срок удостоверения должен быть в будущем и не превышать заданные {settings.IdentityLifetimeDays} дней (абсолютный максимум — 366 дней).");

        using var operation = state.LockProvisioning();
        using var rotation = new CancellationTokenSource(TimeSpan.FromSeconds(settings.UpstreamTimeoutSeconds));
        var keys = direction == "incoming" ? incomingKeys : outgoingKeys;
        using var current = keys.Load();
        bool first = operationName == "init-root";
        if (first ? current.Generation != 0 : current.Generation == 0)
            throw new InvalidOperationException("Для существующего корня используйте rotate. Для новой настройки выполните init-root.");
        using var root = first ? await keys.CreateOrLoadRootAsync(token => GatewayPqChannel.GenerateRootAsync(helper, token),
            rotation.Token) : keys.LoadRoot();
        ulong generation = checked(current.Generation + 1);
        byte[] payload = first ? current.CopyPayload() : await GatewayPqChannel.GeneratePrivateKeyAsync(helper, rotation.Token);
        try
        {
            using var next = GatewayPqIdentity.Create(payload);
            string publicKey = await GatewayPqChannel.ReadPublicIdentityAsync(helper, next, rotation.Token);
            byte[] publicIdentity = GatewayPeerIdentity.Parse(publicKey);
            byte[] proof = await GatewayPqChannel.SignRootAsync(helper, root, publicIdentity, generation,
                notAfter.ToUnixTimeSeconds(), rotation.Token);
            if (!keys.TryRotate(current, root, payload, publicIdentity, proof))
                throw new InvalidOperationException("Поколение ключей уже изменилось. Повторите команду.");
            Console.WriteLine($"BLOCKPOST_PEER_IDENTITY={Convert.ToBase64String(root.RootIdentity.Span)}");
            Console.WriteLine($"BLOCKPOST_IDENTITY_GENERATION={generation} expires={notAfter:O}");
            return 0;
        }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(payload); }
    }
    if (args[0] == "peer")
    {
        if (args[1] == "list")
            Console.WriteLine(System.Text.Encoding.UTF8.GetString(CompactJose.Serialize(learning.ListPeers())));
        else
        {
            ulong? minimum = args is ["peer", "min-serial", _, var serial] ?
                ulong.Parse(serial, NumberStyles.None, CultureInfo.InvariantCulture) : null;
            Console.WriteLine(await GatewayDirectionControl.RequestPeerActionAsync(controlPath, args[2], minimum));
        }
        return 0;
    }
    if (args[0] == "learning")
    {
        if (args[1] is "fingerprints" or "compare")
        {
            using var identityTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(settings.UpstreamTimeoutSeconds));
            var (incomingIdentity, outgoingIdentity) = await ReadAdvertisedIdentitiesAsync(identityTimeout.Token);
            var reports = new GatewayPeerReport(learning);
            Console.WriteLine(args is ["learning", "compare", var peerFile]
                ? reports.Compare(incomingIdentity, outgoingIdentity, ReadPeerReport(peerFile))
                : reports.Report(incomingIdentity, outgoingIdentity));
            return 0;
        }

        if (args is ["learning", "pending"])
        {
            Console.WriteLine(System.Text.Encoding.UTF8.GetString(CompactJose.Serialize(learning.ListPeers(pendingOnly: true))));
            return 0;
        }
        if (args is ["learning", "approve" or "reject", var fingerprint])
        {
            bool approve = args[1] == "approve";
            int resolved = approve ? learning.Approve(fingerprint) : learning.Reject(fingerprint);
            Console.WriteLine(approve ? $"BLOCKPOST_LEARNING_APPROVED {resolved}" : $"BLOCKPOST_LEARNING_REJECTED {resolved}");
            return resolved > 0 ? 0 : 1;
        }
        if (args is ["learning", "disable"])
            learning.Disable();
        var status = args is ["learning", "enable", var duration, "--from", var sources]
            ? learning.Enable(ParseDuration(duration), sources) : learning.ReadStatus();
        Console.WriteLine(status is null ? "BLOCKPOST_LEARNING_DISABLED" : $"BLOCKPOST_LEARNING_ACTIVE expires={status.ExpiresAtUtc:O}");
        return 0;
    }

    var trust = new GatewayTrustRegistry(settings.TrustFile, httpRoutes, routes, validateIdentity: GatewayPeerIdentity.ParseReference);
    using var directions = new GatewayDirectionControl(stateDirectory);
    var transportTimeout = TimeSpan.FromSeconds(settings.UpstreamTimeoutSeconds);
    GatewayPqIdentity LoadIdentity(GatewayPqIdentityStore keys)
    {
        if (state.Gate.OpenExisting(ValidateInstallation) != readyId)
            throw new InvalidOperationException("The installation changed while the Gateway was running.");
        return keys.Load();
    }

    var pending = new GatewayPendingHandshakes(settings.MaximumPendingHandshakes, settings.MaximumPendingHandshakesPerIp);
    var tunnel = new GatewaySecureInbound(routes, trust, peerPolicy, learning, () => LoadIdentity(incomingKeys), helper, socketPath,
        state.OpenJournal, transportTimeout, TimeSpan.FromSeconds(settings.PreAuthTimeoutSeconds),
        settings.MaximumConcurrentTunnels, pending, directions.EnterIncoming);
    var outboundPath = OptionalAbsolutePath("BLOCKPOST_OUTBOUND_CONFIG");
    var outboundSettings = outboundPath is null ? null : GatewayOutboundSettings.Load(outboundPath);
    if (outboundSettings?.ClientIdentity is { } outboundCertificate &&
        (direct?.CertificateFile ?? windowsSettings?.CertificateFile) is { } inboundCertificate)
    {
        // Сравниваем сами открытые ключи, в том числе когда один ключ попал в два разных PEM-файла.
        using var incomingCert = X509Certificate2.CreateFromPem(File.ReadAllText(inboundCertificate));
        using var outgoingCert = X509Certificate2.CreateFromPem(File.ReadAllText(outboundCertificate.CertificateFile));
        if (incomingCert.GetPublicKey().AsSpan().SequenceEqual(outgoingCert.GetPublicKey()))
            throw new InvalidDataException("Входящий и исходящий внешние TLS-ключи должны быть раздельными.");
    }
    var outbound = outboundSettings is null ? null : new GatewayOutboundService(outboundSettings,
        socketPath, () => LoadIdentity(outgoingKeys), learning, peerPolicy, settings.MaximumConcurrentTunnels, transportTimeout, helper,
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
    await using var control = directions.BuildHost(controlPath, peerPolicy);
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

    async Task<(string Incoming, string Outgoing)> ReadAdvertisedIdentitiesAsync(CancellationToken token)
    {
        using var incoming = incomingKeys.Load();
        using var outgoing = outgoingKeys.Load();
        return (await GatewayPqChannel.ReadAdvertisedIdentityAsync(helper, incoming, token),
            await GatewayPqChannel.ReadAdvertisedIdentityAsync(helper, outgoing, token));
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

static void PrintIdentityStatus(string direction, GatewayPqIdentityStore store,
    GatewayExchangeSettings settings, DateTimeOffset now)
{
    using var identity = store.Load();
    if (identity.Generation == 0 || identity.NotAfterUnixSeconds == 0)
    {
        Console.WriteLine($"BLOCKPOST_IDENTITY_STATUS direction={direction} state=unrooted generation=0 " +
            $"rotateAfterDays={settings.IdentityRotationAfterDays} lifetimeDays={settings.IdentityLifetimeDays}");
        return;
    }

    var expires = DateTimeOffset.FromUnixTimeSeconds(checked((long)identity.NotAfterUnixSeconds));
    var rotationDue = expires.AddDays(settings.IdentityRotationAfterDays - settings.IdentityLifetimeDays);
    string state = now >= expires ? "expired" : now >= rotationDue ? "rotation-due" : "current";
    Console.WriteLine($"BLOCKPOST_IDENTITY_STATUS direction={direction} state={state} generation={identity.Generation} " +
        $"rotateAfterDays={settings.IdentityRotationAfterDays} lifetimeDays={settings.IdentityLifetimeDays} " +
        $"rotationDue={rotationDue:O} expires={expires:O}");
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
    var buffer = new byte[GatewayPeerReport.MaximumReportBytes + 1];
    int count = file.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
    if (count == buffer.Length)
        throw new InvalidDataException("The fingerprint report is too large.");
    return new System.Text.UTF8Encoding(false, true).GetString(buffer, 0, count);
}

static TimeSpan ParseDuration(string value)
{
    if (value.Length < 2 || !long.TryParse(value.AsSpan(0, value.Length - 1), NumberStyles.None,
            CultureInfo.InvariantCulture, out long amount) || amount <= 0)
        throw new FormatException("Specify a positive duration of up to one hour, for example 30m.");
    return value[^1] switch
    {
        's' => TimeSpan.FromSeconds(amount),
        'm' => TimeSpan.FromMinutes(amount),
        'h' => TimeSpan.FromHours(amount),
        _ => throw new FormatException("Use a duration suffix of s, m or h.")
    };
}
