using System.Net;
using System.Security.Cryptography;
using System.Text;
using BlockPost;
using BlockPost.Administration;
using BlockPost.Exchange;
using BlockPost.Installation;
using Microsoft.AspNetCore.Server.Kestrel.Core;

if (args.Length != 5 || !Path.IsPathFullyQualified(args[0]) || !Path.IsPathFullyQualified(args[1]) ||
    !int.TryParse(args[2], out int receiverPort) || receiverPort is < 1024 or > 65535 ||
    !int.TryParse(args[3], out int gatewayConnectPort) || gatewayConnectPort is < 1024 or > 65535 ||
    receiverPort == gatewayConnectPort || args[4] != $"127.0.0.1:{receiverPort}")
    throw new ArgumentException("Укажите scratch, SQLite, порт приёмника, порт CONNECT и 127.0.0.1:<порт приёмника>.");

const string origin = "https://soap.fixture.invalid";
const string mediaType = "text/xml; charset=utf-8";
const string soapAction = "\"urn:blockpost:fixture#Submit\"";
const int maximumEnvelopeBytes = 2 * 1024 * 1024;
var timeout = TimeSpan.FromSeconds(15);
var cases = new[]
{
    new SoapCase("compact", BuildSoap("compact-request", 137), BuildSoap("compact-reply", 241)),
    new SoapCase("pull", BuildSoap("pull-request", PullSpool.PartBytes), BuildSoap("pull-reply", PullSpool.PartBytes + 1))
};
ExchangeHeader[] headers = [new("Content-Type", mediaType), new("SOAPAction", soapAction)];

string scratch = Directory.CreateDirectory(Path.Combine(args[0], Guid.NewGuid().ToString("N"))).FullName;
string data = Directory.CreateDirectory(Path.Combine(scratch, "data")).FullName;
string secrets = Directory.CreateDirectory(Path.Combine(scratch, "secrets")).FullName;
string adminKey = Path.Combine(secrets, "admin.key");
var installation = new ServerSetup(Directory.CreateDirectory(Path.Combine(scratch, "card")).FullName, data, adminKey,
    Directory.CreateDirectory(Path.Combine(scratch, "journal")).FullName);
Guid installationId = installation.Gate.PrepareNew();
Directory.CreateDirectory(Path.Combine(data, "administrators"));
AdminCredentialStore.CreateEncryptionKey(adminKey);
installation.Accounts(installationId).Create("exchange-fixture", Convert.ToHexString(RandomNumberGenerator.GetBytes(24)));
installation.Settings().Save(new NodeSettings("exchange-fixture", "127.0.0.1", "UTC"));
using var recipient = installation.Keys().CreateOrLoad();
installation.Gate.CompleteSetup(installation.ValidateReadyState);

// Этот ключ нужен только для сохранённого SOAP-конверта. Шлюзы используют отдельные PQ-ключи.
using var sender = ECDsa.Create(ECCurve.NamedCurves.nistP256);
string trustPath = Path.Combine(data, "trust.json");
File.WriteAllBytes(trustPath, CompactJose.Serialize(new GatewayTrustEntry[]
{
    new(Convert.ToBase64String(sender.ExportSubjectPublicKeyInfo()), ExchangeProtocol.GatewayRole, [origin], "fixture")
}));
string databasePath = Path.Combine(data, "exchange.sqlite");
var database = BlacklistStore.OpenExternal(databasePath, args[1]);
var replay = database.OpenReplayStore(installationId, initialize: true);
var limits = new TransferLimits(database.OpenTransferLimitStore(installationId), configuredMaximum: 2);
var senderSpool = new PullSpool(Path.Combine(scratch, "sender-spool"), 8 * 1024 * 1024);
var receiverSpool = new PullSpool(Path.Combine(data, "receiver-spool"), 8 * 1024 * 1024);

int backendCalls = 0;
await using var backend = CreateHost(0);
backend.Run(async context =>
{
    Interlocked.Increment(ref backendCalls);
    var match = Array.Find(cases, item => item.Name == context.Request.Query["id"].ToString());
    if (match is null || context.Request.Path != "/soap" || context.Request.Method != "POST" ||
        context.Request.ContentLength != match.Request.Length || context.Request.Headers["SOAPAction"].ToString() != soapAction ||
        !string.Equals(context.Request.ContentType, mediaType, StringComparison.OrdinalIgnoreCase))
    {
        context.Response.StatusCode = StatusCodes.Status422UnprocessableEntity;
        return;
    }
    byte[] requestSha = await SHA256.HashDataAsync(context.Request.Body, context.RequestAborted);
    if (!requestSha.SequenceEqual(SHA256.HashData(match.Request)))
    {
        context.Response.StatusCode = StatusCodes.Status422UnprocessableEntity;
        return;
    }
    Interlocked.Increment(ref match.ValidDispatches);
    context.Response.StatusCode = StatusCodes.Status202Accepted;
    context.Response.ContentType = mediaType;
    context.Response.ContentLength = match.Reply.Length;
    await context.Response.Body.WriteAsync(match.Reply, context.RequestAborted);
});
await backend.StartAsync();

HttpRouteDefinition[] routes = [new(origin, "127.0.0.1", new Uri(backend.Urls.Single()).Port) { AllowedPath = "/soap" }];
var routeTable = new HttpRouteTable(routes);
var trust = new GatewayTrustRegistry(trustPath, routeTable, new TcpRouteTable([]));
using var upstream = new AstraUpstream(routeTable, maximumEnvelopeBytes);
var settings = new GatewayExchangeSettings(null, null, null, databasePath, args[1], trustPath, maximumEnvelopeBytes,
    maximumEnvelopeBytes, 60, 5, (int)timeout.TotalSeconds, routes, [], 4, 4096);
var learning = database.OpenLearningStore(installationId);
var compact = new GatewayExchangeEndpoint(installation, trust, database, replay, upstream,
    new ExchangeProtocol(new CompactJose(maximumEnvelopeBytes)), installationId, maximumEnvelopeBytes, 60, 5, timeout, learning, limits);
using var pull = new GatewayPullEndpoint(installation, trust, database, replay, upstream, receiverSpool,
    limits, TimeSpan.FromSeconds(60), installationId, settings, learning);

int compactRequests = 0, offers = 0, frames = 0;
await using var receiver = CreateHost(receiverPort);
receiver.MapPost("/plain", async (HttpContext context) =>
{
    if (context.Request.ContentLength is not (>= 1 and <= 4096) ||
        !string.Equals(context.Request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
        return Results.BadRequest();
    var payload = new byte[checked((int)context.Request.ContentLength.Value)];
    await context.Request.Body.ReadExactlyAsync(payload, context.RequestAborted);
    return Results.Bytes(payload, "application/octet-stream");
});
receiver.MapPost("/blockpost/v1/exchange", async (HttpContext context) =>
{
    switch (context.Request.ContentType)
    {
        case "application/jose":
            Interlocked.Increment(ref compactRequests);
            return await compact.Exchange(context);
        case PullExchangeProtocol.OfferMediaType:
            Interlocked.Increment(ref offers);
            return await pull.ExchangeAsync(context);
        case PullExchangeProtocol.FrameMediaType:
            Interlocked.Increment(ref frames);
            return await pull.ExchangeAsync(context);
        default:
            return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
    }
});
await receiver.StartAsync();

var endpoint = new Uri($"http://{args[4]}/blockpost/v1/exchange");
using var compactClient = new GatewayHttpExchange(endpoint, recipient.ExportSigningSpki(), recipient.ExportEncryptionSpki(),
    ExchangeProtocol.GatewayRole, maximumEnvelopeBytes, maximumEnvelopeBytes, TimeSpan.FromSeconds(60), timeout,
    allowHttp: false, gatewayConnectPort: gatewayConnectPort);
using var pullClient = new PullHttpExchange(endpoint, recipient.ExportSigningSpki(), recipient.ExportEncryptionSpki(),
    ExchangeProtocol.GatewayRole, maximumEnvelopeBytes, TimeSpan.FromSeconds(60), timeout,
    allowHttp: false, openDatagram: (_, _, _, _) => throw new InvalidOperationException("Pull попытался обойти туннель по UDP."),
    ipv4Only: false, gatewayConnectPort: gatewayConnectPort);

Console.WriteLine("PQ_EXCHANGE_READY");
while (await Console.In.ReadLineAsync() is { } instruction && instruction != "quit")
{
    bool expectedSuccess = instruction == "positive";
    Require(expectedSuccess || instruction == "negative", "Ожидается positive, negative или quit.");
    var before = ReadCounters();
    var compactCase = cases[0];
    var pullCase = cases[1];
    int compactDispatches = Volatile.Read(ref compactCase.ValidDispatches);
    int pullDispatches = Volatile.Read(ref pullCase.ValidDispatches);
    var compactReply = await compactClient.SendAsync(origin, $"/soap?id={compactCase.Name}", "POST", headers,
        compactCase.Request, sender, CancellationToken.None);
    using var body = new MemoryStream(pullCase.Request, writable: false);
    using var pullReply = await pullClient.SendAsync(new PullRequest(origin, $"/soap?id={pullCase.Name}", "POST", headers),
        body, body.Length, senderSpool, sender, CancellationToken.None);
    var after = ReadCounters();
    if (expectedSuccess)
    {
        Require(compactReply.StatusCode == 202 && SHA256.HashData(compactCase.Reply).SequenceEqual(SHA256.HashData(compactReply.Body)),
            "Не совпал код или SHA-256 ответа HTTP Exchange.");
        using var received = pullReply.OpenRead();
        byte[] responseSha = await SHA256.HashDataAsync(received);
        Require(pullReply.StatusCode == 202 && pullReply.Verified && SHA256.HashData(pullCase.Reply).SequenceEqual(responseSha),
            "Не совпал проверенный ответ Pull.");
        Require(after.Compact == before.Compact + 1 && after.Offers == before.Offers + 1 && after.Frames >= before.Frames + 2 &&
            after.Backend == before.Backend + 2 && Volatile.Read(ref compactCase.ValidDispatches) == compactDispatches + 1 &&
            Volatile.Read(ref pullCase.ValidDispatches) == pullDispatches + 1,
            "Штатные обработчики должны получить один Exchange и один многочастный Pull.");
        Console.WriteLine("PQ_EXCHANGE_POSITIVE_PASS");
    }
    else
    {
        Require(compactReply.StatusCode >= 400 && pullReply.StatusCode >= 400 && !pullReply.Verified && after == before,
            "При недоступном туннеле запрос дошёл до приёмника либо был выдан как успешный.");
        Console.WriteLine("PQ_EXCHANGE_NEGATIVE_PASS");
    }
}

(int Compact, int Offers, int Frames, int Backend) ReadCounters() =>
    (Volatile.Read(ref compactRequests), Volatile.Read(ref offers), Volatile.Read(ref frames), Volatile.Read(ref backendCalls));

static WebApplication CreateHost(int port)
{
    var builder = WebApplication.CreateSlimBuilder();
    builder.Logging.ClearProviders();
    builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, port,
        listener => listener.Protocols = HttpProtocols.Http1));
    return builder.Build();
}

static byte[] BuildSoap(string marker, int payloadBytes) => Encoding.UTF8.GetBytes(
    "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><Fixture>" + marker +
    new string('A', payloadBytes) + "</Fixture></s:Body></s:Envelope>");

static void Require(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}

sealed record SoapCase(string Name, byte[] Request, byte[] Reply)
{
    public int ValidDispatches;
}
