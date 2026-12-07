using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using BlockPost;
using BlockPost.Audit;
using BlockPost.Exchange;
using BlockPost.Installation;
using BlockPost.Security;

if (args is not [var sqlite] || !Path.IsPathFullyQualified(sqlite))
    throw new ArgumentException("Supply the absolute path of the native SQLite library.");

using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
var scratch = Directory.CreateTempSubdirectory("blockpost-gateway-admission-");
try
{
    await VerifyAdmissionAsync(scratch.FullName, sqlite, deadline.Token);
}
finally
{
    scratch.Delete(recursive: true);
}

static async Task VerifyAdmissionAsync(string scratch, string sqlite, CancellationToken token)
{
    const string route = "fixture";
    const int handshakeLimit = 4096;
    const long lifetimeSeconds = 120;
    DateOnly firstDate = DateOnly.FromDateTime(DateTime.UtcNow);
    using var backend = new TcpListener(IPAddress.Loopback, 0);
    backend.Start();
    var routes = new TcpRouteTable([new(route, "127.0.0.1", ((IPEndPoint)backend.LocalEndpoint).Port)]);
    using var trustedSigner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    using var unknownSigner = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    var unlockFile = Path.Combine(scratch, "vault.key");
    File.WriteAllBytes(unlockFile, RandomNumberGenerator.GetBytes(32));
    var trustFile = Path.Combine(scratch, "trust.json");
    File.WriteAllBytes(trustFile, CompactJose.Serialize(new GatewayTrustEntry[]
    {
        new(Convert.ToBase64String(trustedSigner.ExportSubjectPublicKeyInfo()), TunnelProtocol.GatewayRole, [], "fixture", [route])
    }));
    if (!OperatingSystem.IsWindows())
    {
        File.SetUnixFileMode(unlockFile, UnixFileMode.UserRead);
        File.SetUnixFileMode(trustFile, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    var keys = new VaultExchangeKeyStore(Path.Combine(scratch, "keys.sqlite"), sqlite, unlockFile, "gateway-admission-test");
    var state = new AdmissionFixtureHost(scratch, keys);
    var installationId = state.Gate.PrepareNew();
    using var gatewayKeys = keys.CreateOrLoad();
    var blacklist = BlacklistStore.OpenExternal(Path.Combine(scratch, "exchange.sqlite"), sqlite);
    var replay = blacklist.OpenReplayStore(installationId, initialize: true);
    state.Gate.CompleteSetup(state.ValidateReadyState);

    var protocol = new TunnelProtocol(new CompactJose(handshakeLimit));
    var trust = new GatewayTrustRegistry(trustFile, new HttpRouteTable([]), routes);
    var endpoint = new GatewayTunnelEndpoint(state, trust, blacklist, replay, routes, protocol, installationId,
        maxHandshakeBytes: handshakeLimit, maxLifetimeSeconds: lifetimeSeconds, allowedClockSkewSeconds: 5,
        connectTimeout: TimeSpan.FromSeconds(5), maximumConcurrentTunnels: 1);
    using var recipient = CompactJose.ImportRecipientKey(gatewayKeys.ExportEncryptionSpki());
    using var gatewaySigner = CompactJose.ImportSignatureKey(gatewayKeys.ExportSigningSpki());
    string recipientKeyId = CompactJose.GetKeyId(gatewayKeys.ExportEncryptionSpki());

    var original = SealOpen(trustedSigner, expiresInSeconds: 30);
    string acknowledgement = await RunOpenAsync(original.Signed, expectAccepted: true)
        ?? throw new InvalidOperationException("The authorized fixture did not receive an acknowledgement.");
    _ = protocol.OpenAccept(acknowledgement, route, original.Id, original.Signed, original.Content.ReplyKey,
        gatewaySigner, CompactJose.GetKeyId(gatewayKeys.ExportSigningSpki()));
    using var admittedBackend = await backend.AcceptTcpClientAsync(token);

    // All opens use throwaway keys and an in-process endpoint backed exclusively by loopback sockets.
    _ = await RunOpenAsync(original.Signed, expectAccepted: false);
    _ = await RunOpenAsync(SealOpen(trustedSigner, expiresInSeconds: -1).Signed, expectAccepted: false);
    _ = await RunOpenAsync(SealOpen(unknownSigner, expiresInSeconds: 30).Signed, expectAccepted: false);
    if (backend.Pending())
        throw new InvalidOperationException("A rejected opening reached the TCP backend.");

    var journal = state.OpenJournal();
    ConnectionRejectionReason?[] reasons = new[] { firstDate, DateOnly.FromDateTime(DateTime.UtcNow) }.Distinct()
        .SelectMany(date => journal.ReadPage(date, new(), 0, DailyConnectionJournal.MaximumPageSize).Entries)
        .Select(entry => entry.RejectionReason).ToArray();
    // The Gateway records rejected signed metadata, including expiry, as InvalidSignature.
    ConnectionRejectionReason?[] expected =
        [null, ConnectionRejectionReason.Replay, ConnectionRejectionReason.InvalidSignature, ConnectionRejectionReason.UnknownPeer];
    if (!reasons.SequenceEqual(expected))
        throw new InvalidOperationException($"Unexpected Gateway admission decisions: {string.Join(", ", reasons)}");

    Console.WriteLine("PASS: authorized opening reached the backend; duplicate, expired and unknown-peer opens were rejected.");

    (string Id, string Signed, TunnelOpenContent Content) SealOpen(ECDsa signer, int expiresInSeconds)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string id = TunnelProtocol.CreateRequestId();
        var content = TunnelProtocol.CreateOpenContent(route);
        return (id, protocol.SealOpen(content, TunnelProtocol.GatewayRole, id, now - 2, now + expiresInSeconds,
            signer, CompactJose.GetKeyId(signer.ExportSubjectPublicKeyInfo()), recipient, recipientKeyId), content);
    }

    async Task<string?> RunOpenAsync(string signed, bool expectAccepted)
    {
        using var wire = new TcpListener(IPAddress.Loopback, 0);
        wire.Start();
        using var clientWire = new TcpClient();
        await clientWire.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)wire.LocalEndpoint).Port, token);
        using var serverWire = await wire.AcceptTcpClientAsync(token);
        using var clientSocket = WebSocket.CreateFromStream(clientWire.GetStream(), false, null, Timeout.InfiniteTimeSpan);
        using var serverSocket = WebSocket.CreateFromStream(serverWire.GetStream(), true, null, Timeout.InfiniteTimeSpan);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task handling = endpoint.RunDirectAsync(serverSocket, IPAddress.Loopback, stop.Token);
        try
        {
            await TunnelPump.SendHandshakeAsync(clientSocket, signed, token);
            if (expectAccepted)
                return await TunnelPump.ReadHandshakeAsync(clientSocket, handshakeLimit, token);
            await handling.WaitAsync(token);
            return null;
        }
        finally
        {
            await stop.CancelAsync();
            await handling.WaitAsync(token);
        }
    }
}

// Этот тест проверяет неизменённый обработчик отдельного BlockPost.Server.
// Точки входа нового Gateway проверяются сквозным стендом gateway-quickstart.
sealed class AdmissionFixtureHost(string scratch, IExchangeKeyStore keys) : ITunnelHost
{
    private readonly string _journal = CreateJournalDirectory(scratch);

    public InstallationGate Gate { get; } = new(
        Directory.CreateDirectory(Path.Combine(scratch, "card")).FullName,
        Directory.CreateDirectory(Path.Combine(scratch, "data")).FullName);

    public IExchangeKeyStore Keys() => keys;

    public DailyConnectionJournal OpenJournal() => new(_journal, TimeZoneInfo.Utc);

    public void ValidateReadyState(string directory, Guid installationId)
    {
        using var storedKeys = keys.Load();
        _ = OpenJournal();
    }

    private static string CreateJournalDirectory(string scratch)
    {
        string path = Path.Combine(scratch, "journal");
        return OperatingSystem.IsWindows()
            ? Directory.CreateDirectory(path).FullName
            : Directory.CreateDirectory(path,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute).FullName;
    }
}
