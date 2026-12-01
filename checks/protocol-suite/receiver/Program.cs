using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BlockPost;
using BlockPost.Administration;
using BlockPost.Exchange;
using BlockPost.Installation;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Server.Kestrel.Core;

if (args.Length is not (2 or 3) || args.Length == 3 &&
    args[2] is not ("--transport-selection-only" or "--window-recovery-only" or "--http-window-only" or "--hybrid-window-only") ||
    !Path.IsPathFullyQualified(args[0]) || !Path.IsPathFullyQualified(args[1]))
    throw new ArgumentException("Укажите абсолютные пути каталога прогона и библиотеки SQLite.");

const int MiB = 1024 * 1024;
const int affectedPart = 1;
const int windowFirstPart = 4;
const int windowLastPart = 5;
const string windowRecoveryScenario = "receiver-window-kcp-recovery";
const string transportRecheckScenario = "transport-selection-http-recheck";
const string httpWindowScenario = "receiver-http-window";
const string origin = "https://zayavki.invalid";
const string authority = "private-zayavki.test:500";
const string soapNs = "http://schemas.xmlsoap.org/soap/envelope/";
int partBytes = PullSpool.PartBytes;
Require(partBytes == 256 * 1024, "Ожидались чанки по 256 КиБ.");
string scratch = Directory.CreateDirectory(Path.Combine(args[0], Guid.NewGuid().ToString("N"))).FullName;
Console.WriteLine("CHECK_RUN=" + scratch);

byte[] requestBody = Encoding.UTF8.GetBytes($"""<s:Envelope xmlns:s="{soapNs}"><s:Body><Submit>{new string('x', 2 * partBytes)}</Submit></s:Body></s:Envelope>""");
byte[] selectionBody = Encoding.UTF8.GetBytes($"""<s:Envelope xmlns:s="{soapNs}"><s:Body><Submit>{new string('s', 6 * partBytes)}</Submit></s:Body></s:Envelope>""");
byte[] recheckBody = Encoding.UTF8.GetBytes($"""<s:Envelope xmlns:s="{soapNs}"><s:Body><Submit>{new string('r', 13 * partBytes)}</Submit></s:Body></s:Envelope>""");
byte[] responseBody = Encoding.UTF8.GetBytes($"""<s:Envelope xmlns:s="{soapNs}"><s:Body><SubmitResponse>ok</SubmitResponse></s:Body></s:Envelope>""");
byte[] slicedResponse = Encoding.UTF8.GetBytes($"""<s:Envelope xmlns:s="{soapNs}"><s:Body><SubmitResponse>{new string('y', partBytes + 19)}</SubmitResponse></s:Body></s:Envelope>""");
string partSha = Hash(requestBody.AsSpan(partBytes, partBytes));
var backendCalls = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
await using var backend = Host();
backend.Run(async context =>
{
    string scenario = context.Request.Query["case"].ToString();
    byte[] expectedBody = scenario switch
    {
        transportRecheckScenario => recheckBody,
        _ when scenario == windowRecoveryScenario || scenario.StartsWith("transport-selection-", StringComparison.Ordinal) => selectionBody,
        _ => requestBody
    };
    Require(backendCalls.AddOrUpdate(scenario, 1, (_, count) => count + 1) == 1, "SOAP вызван повторно.");
    Require(context.Request.Path == "/soap" && context.Request.Method == "POST" &&
        context.Request.Host.Value == authority && context.Request.ContentLength == expectedBody.Length,
        "Получатель отправил неверное обращение к SOAP.");
    using var received = new MemoryStream();
    await context.Request.Body.CopyToAsync(received, context.RequestAborted);
    Require(received.ToArray().AsSpan().SequenceEqual(expectedBody), "SOAP получен с изменённым телом.");
    context.Response.ContentType = "text/xml";
    byte[] reply = scenario == "receiver-slices" ? slicedResponse : responseBody;
    context.Response.ContentLength = reply.Length;
    await context.Response.Body.WriteAsync(reply, context.RequestAborted);
});
await backend.StartAsync();

var data = Directory.CreateDirectory(Path.Combine(scratch, "data")).FullName;
var card = Directory.CreateDirectory(Path.Combine(scratch, "card")).FullName;
var journal = Directory.CreateDirectory(Path.Combine(scratch, "journal")).FullName;
var secrets = Directory.CreateDirectory(Path.Combine(scratch, "secrets")).FullName;
string adminKey = Path.Combine(secrets, "admin.key");
var setup = new ServerSetup(card, data, adminKey, journal);
Guid installationId = setup.Gate.PrepareNew();
Directory.CreateDirectory(Path.Combine(data, "administrators"));
AdminCredentialStore.CreateEncryptionKey(adminKey);
setup.Accounts(installationId).Create("soap-fixture", Convert.ToHexString(RandomNumberGenerator.GetBytes(24)));
setup.Settings().Save(new NodeSettings("dedup-receiver", "127.0.0.1", "UTC"));
using var keys = setup.Keys().CreateOrLoad();
setup.Gate.CompleteSetup(setup.ValidateReadyState);

using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
byte[] signerPublic = signer.ExportSubjectPublicKeyInfo();
var trustPath = Path.Combine(data, "trust.json");
File.WriteAllBytes(trustPath, CompactJose.Serialize(new GatewayTrustEntry[]
{
    new(Convert.ToBase64String(signerPublic), ExchangeProtocol.GatewayRole, [origin], "fixture")
}));
var routes = new HttpRouteDefinition[]
{
    new(origin, "127.0.0.1", new Uri(backend.Urls.Single()).Port) { UpstreamAuthority = authority, AllowedPath = "/soap" }
};
var settings = new GatewayExchangeSettings(null, null, null, Path.Combine(data, "exchange.sqlite"), args[1], trustPath,
    4 * MiB, 4 * MiB, 180, 5, 15, routes, [], 4, 2048);
var db = BlacklistStore.OpenExternal(settings.DatabaseFile, settings.SqliteLibrary);
var replay = db.OpenReplayStore(installationId, initialize: true);
var limits = new TransferLimits(db.OpenTransferLimitStore(installationId), 2);
var routeTable = new HttpRouteTable(routes);
var trust = new GatewayTrustRegistry(trustPath, routeTable, new TcpRouteTable([]));
var wanKeys = new GatewayWanSettings(Path.Combine(scratch, "wan.sock"),
    ["SHA256:" + Convert.ToHexString(SHA256.HashData(signerPublic))]).ReadSigningKeyIds();
var senderSpool = new PullSpool(Path.Combine(scratch, "sender-spool"), 16L * MiB);
using var upstream = new AstraUpstream(routeTable, settings.MaximumBodyBytes);
using var receiver = new GatewayPullEndpoint(setup, trust, db, replay, upstream,
    new PullSpool(Path.Combine(data, "spool"), 16L * MiB), limits, TimeSpan.FromSeconds(90), installationId,
    settings, db.OpenLearningStore(installationId));

var frames = new ConcurrentQueue<Observation>();
Scenario? mode = null;
int transportDelay = 0;
int fault = 0;
int rejectRecoveryHttp = 0;
HybridDatagramFault? hybridDatagramFault = null;
await using var udp = new PullUdpServer(new IPEndPoint(IPAddress.Loopback, 0),
    id => receiver.TryCopyUdpSecret(id, wanKeys), DispatchDatagramAsync, id => receiver.IsUdpAdmitted(id, wanKeys));

async Task<byte[]?> DispatchDatagramAsync(byte[] frame, IPEndPoint remote, CancellationToken token)
{
    string id = PullExchangeProtocol.ReadTransferId(frame);
    var seen = ReadCommand(id, frame);
    if (Volatile.Read(ref hybridDatagramFault) is { } hybrid && hybrid.TransferId == id &&
        seen.Command is { Operation: PullExchangeProtocol.StorePart, Part: 0 })
    {
        await hybrid.TcpPrefixStaged.Task.WaitAsync(token);
        byte[]? response = hybrid.Commit ? await receiver.DispatchUdpAsync(frame, remote, token, wanKeys) : null;
        Observe("UDP", id, frame, response, seen, true);
        if (hybrid.Commit && response is null)
            hybrid.Interrupted.TrySetException(new InvalidOperationException("Получатель не подтвердил запись UDP-части."));
        else
            hybrid.Interrupted.TrySetResult();
        return null;
    }
    int delay = Volatile.Read(ref transportDelay);
    if (delay == 1 && seen.Command is { Operation: PullExchangeProtocol.StorePart, Part: 0 or 1 } ||
        delay == 3 && seen.Command is { Operation: PullExchangeProtocol.StorePart, Part: >= 3 })
        await Task.Delay(350, token);
    bool lose = mode is not null && delay == 0 &&
        seen.Command is { Operation: PullExchangeProtocol.StorePart, Part: affectedPart } &&
        Interlocked.CompareExchange(ref fault, 1, 0) == 0;
    byte[]? reply = lose && mode == Scenario.Missing ? null :
        await receiver.DispatchUdpAsync(frame, remote, token, wanKeys);
    Observe("UDP", id, frame, reply, seen, lose);
    return lose ? null : reply;
}

await using var receiverHost = Host();
receiverHost.Run(async context =>
{
    Require(context.Request.Method == "POST" && context.Request.Path == "/blockpost/v1/exchange",
        "Неожиданный входящий HTTP-запрос.");
    if (context.Request.ContentType == PullExchangeProtocol.OfferMediaType)
    {
        var offer = await receiver.ExchangeAsync(context, wanKeys, udp.LocalEndpoint.Port);
        await offer.ExecuteAsync(context);
        Console.WriteLine($"OFFER_STATUS={context.Response.StatusCode} UDP_PORT={udp.LocalEndpoint.Port}");
        return;
    }
    Require(context.Request.ContentType == PullExchangeProtocol.FrameMediaType &&
        context.Request.ContentLength is > 0 and <= PullExchangeProtocol.FrameBytes, "Неверный HTTP-кадр.");
    byte[] frame = new byte[checked((int)context.Request.ContentLength!.Value)];
    await context.Request.Body.ReadExactlyAsync(frame, context.RequestAborted);
    using var buffered = new MemoryStream(frame, writable: false);
    context.Request.Body = buffered;
    string id = PullExchangeProtocol.ReadTransferId(frame);
    var seen = ReadCommand(id, frame);
    if (Volatile.Read(ref rejectRecoveryHttp) != 0 &&
        seen.Command is { Operation: PullExchangeProtocol.StorePart, Part: 2 } or
            { Operation: PullExchangeProtocol.PartStatus, Part: windowFirstPart or windowLastPart })
    {
        // Первая проба TCP недоступна, поэтому сценарий доходит до окна KCP
        // при любом темпе сокета. Проверку статуса окна также оставляем на KCP.
        Observe("HTTP", id, frame, null, seen, true);
        context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        return;
    }
    if (Volatile.Read(ref transportDelay) is 2 or 3 && seen.Command is { Operation: PullExchangeProtocol.StorePart, Part: 2 })
        await Task.Delay(1800, context.RequestAborted);
    IResult result;
    if (mode == Scenario.Legacy && seen.Command is { Operation: PullExchangeProtocol.PartStatus, Part: affectedPart })
    {
        // Прежний обработчик возвращает зашифрованный Error 400 внутри HTTP 200.
        byte[] secret = receiver.TryCopyUdpSecret(id, wanKeys) ?? throw new InvalidOperationException("Сессия закрылась.");
        try
        {
            byte[] error = PullExchangeProtocol.Pack(new PullProgress(2, Error: 400));
            result = Results.Bytes(PullExchangeProtocol.SealFrame(id, secret, error, PullExchangeProtocol.ReadNonce(frame)),
                PullExchangeProtocol.FrameMediaType);
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
    }
    else
    {
        result = await receiver.ExchangeAsync(context, wanKeys);
    }
    Observe("HTTP", id, frame, (result as FileContentHttpResult)?.FileContents.ToArray(), seen, false);
    await result.ExecuteAsync(context);
});
await receiverHost.StartAsync();
var endpoint = new Uri(new Uri(receiverHost.Urls.Single()), "/blockpost/v1/exchange");
var protocol = PullExchangeProtocol.CreateControlProtocol(settings.MaximumEnvelopeBytes);
string senderKeyId = CompactJose.GetKeyId(signerPublic);
byte[] receiverPublic = keys.ExportSigningSpki();
string receiverKeyId = CompactJose.GetKeyId(receiverPublic);
using var receiverVerifier = CompactJose.ImportSignatureKey(receiverPublic);
byte[] receiverEncryptionPublic = keys.ExportEncryptionSpki();
using var recipient = CompactJose.ImportRecipientKey(receiverEncryptionPublic);

if (args.Length == 3 && args[2] == "--hybrid-window-only")
{
    await VerifyHybridWindowAsync();
    return;
}

if (args.Length == 3 && args[2] == "--http-window-only")
{
    await VerifyHttpWindowAsync();
    return;
}

if (args.Length == 3 && args[2] == "--window-recovery-only")
{
    await VerifyWindowRecoveryAsync();
    return;
}
await VerifyTransportSelectionAsync();
if (args.Length == 3)
    return;
await VerifyWindowRecoveryAsync();
await VerifyHttpWindowAsync();
await VerifyHybridWindowAsync();

async Task VerifyHybridWindowAsync()
{
    using var tcp = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
    int slice = PullExchangeProtocol.MaximumHttpSliceBytes;
    byte[] first = requestBody[..partBytes];
    byte[] second = requestBody[partBytes..(2 * partBytes)];
    byte[] third = requestBody[(2 * partBytes)..];
    string firstDigest = Hash(first);
    string secondDigest = Hash(second);

    foreach (bool commit in new[] { true, false })
    {
        string scenario = commit ? "receiver-hybrid-committed" : "receiver-hybrid-missing";
        var manifest = new PullManifest(Guid.NewGuid().ToString("N"), requestBody.Length, Hash(requestBody));
        var offer = SealOffer(manifest, [], "/soap?case=" + scenario, signer);
        var offered = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, offer.Envelope);
        var start = OpenOffer(offer, offered.Status, offered.Body);
        var window = await SendFrameAsync(manifest.Id, start.Secret, new(PullExchangeProtocol.UploadHttpWindow), [], tcp: tcp);
        Require(start is { Error: 0, NextPart: 0, Secret.Length: 32, UdpPort: not null } &&
            window.Progress is { Error: 0, NextPart: 0, UploadWindow: 2 }, "Смешанное окно не согласовано.");

        await using var client = new PullUdpClient("127.0.0.1", start.UdpPort!.Value, manifest.Id, start.Secret);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var interrupted = new HybridDatagramFault(manifest.Id, commit);
        Volatile.Write(ref hybridDatagramFault, interrupted);
        byte[] frame = PullExchangeProtocol.SealFrame(manifest.Id, start.Secret,
            PullExchangeProtocol.Pack(new PullCommand(PullExchangeProtocol.StorePart, 0), first));
        var udpStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<byte[]> sending = client.ExchangeAsync(frame, deadline.Token, () => udpStarted.TrySetResult());
        try
        {
            await udpStarted.Task.WaitAsync(deadline.Token);
            // Пока текущая часть идёт по KCP, передаём все префиксы следующей по TCP.
            for (int offset = 0; offset < partBytes - slice; offset += slice)
            {
                var prefix = await SliceAsync(1, secondDigest, second, offset);
                Require(prefix is { Error: 0, NextPart: 0 } && prefix.NextOffset == offset + slice && !sending.IsCompleted,
                    "TCP не передал следующую часть параллельно с текущей по KCP.");
            }
            interrupted.TcpPrefixStaged.TrySetResult();
            await interrupted.Interrupted.Task.WaitAsync(deadline.Token);
            Require(!sending.IsCompleted, "Прерванный канал KCP вернул прикладное подтверждение.");
        }
        finally
        {
            await deadline.CancelAsync();
            try { await sending; }
            catch (OperationCanceledException) when (deadline.IsCancellationRequested) { }
            finally { Volatile.Write(ref hybridDatagramFault, null); }
        }

        var proof = await PartStatusAsync(0, firstDigest);
        Require(proof is { Error: 0 } && proof.NextPart == (commit ? 1 : 0),
            "TCP неверно определил запись текущей части после потери KCP.");
        if (!commit)
        {
            for (int offset = 0; offset < partBytes; offset += slice)
            {
                var restored = await SliceAsync(0, firstDigest, first, offset);
                Require(restored is { Error: 0 } && restored.NextOffset == offset + slice &&
                    restored.NextPart == (offset + slice == partBytes ? 1 : 0),
                    "TCP не записал отсутствующую часть после потери KCP.");
            }
        }
        var secondCommitted = await SliceAsync(1, secondDigest, second, partBytes - slice);
        var firstStatus = await PartStatusAsync(0, firstDigest);
        var secondStatus = await PartStatusAsync(1, secondDigest);
        Require(secondCommitted is { Error: 0, NextPart: 2 } && secondCommitted.NextOffset == partBytes &&
            firstStatus is { Error: 0, NextPart: 2 } && secondStatus is { Error: 0, NextPart: 2 },
            "После смены транспорта потерян буфер следующей части или подтверждение хеша.");

        var last = await SendFrameAsync(manifest.Id, start.Secret, new(PullExchangeProtocol.StorePart, 2), third, tcp: tcp);
        var dispatch = await WaitForFinalStatusAsync(manifest.Id, start.Secret, allowBody: true, tcp: tcp);
        var complete = await SendFrameAsync(manifest.Id, start.Secret, new(PullExchangeProtocol.Complete), [], tcp: tcp);
        Require(last.Progress is { Error: 0, NextPart: 3 } && dispatch.Progress is { Error: 0, Reply.StatusCode: 200 } &&
            dispatch.Body.AsSpan().SequenceEqual(responseBody) && complete.Progress is { Error: 0 } && backendCalls[scenario] == 1,
            "После потери KCP запрос не дошёл побайтно или приложение вызвано повторно.");
        var udpStores = frames.Where(item => item.TransferId == manifest.Id && item.Transport == "UDP").ToArray();
        Require(udpStores is [{ Operation: PullExchangeProtocol.StorePart, Part: 0, Dropped: true }] &&
            udpStores[0].NextPart == (commit ? 1 : null), "Сбой KCP не воспроизведён в нужной точке.");

        async Task<PullProgress?> SliceAsync(long part, string digest, byte[] body, int offset) =>
            (await SendFrameAsync(manifest.Id, start.Secret, new(PullExchangeProtocol.StoreSlice, part)
                { Offset = offset, PartSha256 = digest }, body.AsSpan(offset, slice).ToArray(), tcp: tcp)).Progress;

        async Task<PullProgress?> PartStatusAsync(long part, string digest) =>
            (await SendFrameAsync(manifest.Id, start.Secret,
                new(PullExchangeProtocol.PartStatus, part) { PartSha256 = digest }, [], tcp: tcp)).Progress;
    }
    Console.WriteLine("RECEIVER_HYBRID_UPLOAD_WINDOW=PASS");
}

async Task VerifyHttpWindowAsync()
{
    using var tcp = new HttpClient();
    int slice = PullExchangeProtocol.MaximumHttpSliceBytes;
    var manifest = new PullManifest(Guid.NewGuid().ToString("N"), requestBody.Length, Hash(requestBody));
    var offer = SealOffer(manifest, [], "/soap?case=" + httpWindowScenario, signer);
    var offered = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, offer.Envelope);
    var start = OpenOffer(offer, offered.Status, offered.Body);
    Require(start is { Error: 0, NextPart: 0, Secret.Length: 32 }, "Передача по TCP не открылась.");
    byte[] first = requestBody[..partBytes];
    byte[] second = requestBody[partBytes..(2 * partBytes)];
    string firstDigest = Hash(first);
    string secondDigest = Hash(second);
    var capability = new PullCommand(PullExchangeProtocol.UploadHttpWindow);

    var unnegotiated = await SliceAsync(1, secondDigest, 0, second[..slice]);
    byte[] udpCapability = PullExchangeProtocol.SealFrame(manifest.Id, start.Secret, PullExchangeProtocol.Pack(capability));
    var udpReply = await receiver.DispatchUdpAsync(udpCapability, new IPEndPoint(IPAddress.Loopback, 12346), default, wanKeys);
    var afterUdp = await SliceAsync(1, secondDigest, 0, second[..slice]);
    var opened = await SendFrameAsync(manifest.Id, start.Secret, capability, [], tcp: tcp);
    Require(unnegotiated is { Error: 409, NextPart: 0 } && udpReply is null && afterUdp is { Error: 409, NextPart: 0 } &&
        opened.Progress is { Error: 0, NextPart: 0, UploadWindow: 2 }, "Нарушено согласование окна TCP.");

    // Обе порции могут прийти первыми. Ни один префикс не меняет номер записанной части.
    var prefixes = await Task.WhenAll(SliceAsync(1, secondDigest, 0, second[..slice]), SliceAsync(0, firstDigest, 0, first[..slice]));
    Require(prefixes.All(result => result is { Error: 0, NextPart: 0 } && result.NextOffset == slice),
        "Префиксы двух частей не приняты независимо.");
    byte[] modified = second[..slice];
    modified[0] ^= 1;
    var wrongBytes = await SliceAsync(1, secondDigest, 0, modified);
    var wrongDigest = await SliceAsync(1, firstDigest, 0, second[..slice]);
    byte[] third = requestBody[(2 * partBytes)..];
    var tooFar = await SliceAsync(2, Hash(third), 0, third);
    Require(wrongBytes is { Error: 409 } && wrongDigest is { Error: 409 } && tooFar is { Error: 409 },
        "Получатель принял изменённый повтор или часть за границей окна.");

    for (int offset = slice; offset < partBytes - slice; offset += slice)
    {
        var prefix = await SliceAsync(1, secondDigest, offset, second.AsSpan(offset, slice).ToArray());
        Require(prefix is { Error: 0, NextPart: 0 } && prefix.NextOffset == offset + slice,
            "Будущая часть не подтвердила принятую порцию.");
    }
    var earlyFinal = await SliceAsync(1, secondDigest, partBytes - slice, second[^slice..]);
    var beforeCommit = await PartStatusAsync(1, secondDigest);
    Require(earlyFinal is { Error: 409, NextPart: 0 } && beforeCommit is { Error: 409, NextPart: 0 },
        "Будущая часть получила подтверждение записи раньше первой.");

    var firstCommitted = await SendFrameAsync(manifest.Id, start.Secret, new(PullExchangeProtocol.StorePart, 0), first, tcp: tcp);
    var promoted = await SliceAsync(1, secondDigest, 0, second[..slice]);
    var secondCommitted = await SliceAsync(1, secondDigest, partBytes - slice, second[^slice..]);
    var firstStatus = await PartStatusAsync(0, firstDigest);
    var secondStatus = await PartStatusAsync(1, secondDigest);
    Require(firstCommitted.Progress is { Error: 0, NextPart: 1 } && promoted is { Error: 0, NextPart: 1 } &&
        promoted.NextOffset == partBytes - slice && secondCommitted is { Error: 0, NextPart: 2 } &&
        firstStatus is { Error: 0, NextPart: 2 } && secondStatus is { Error: 0, NextPart: 2 },
        "Буфер следующей части или точные подтверждения записи потерялись.");

    var last = await SendFrameAsync(manifest.Id, start.Secret, new(PullExchangeProtocol.StorePart, 2), third, tcp: tcp);
    var dispatch = await WaitForFinalStatusAsync(manifest.Id, start.Secret, allowBody: true, tcp: tcp);
    var complete = await SendFrameAsync(manifest.Id, start.Secret, new(PullExchangeProtocol.Complete), [], tcp: tcp);
    Require(last.Progress is { Error: 0, NextPart: 3 } && dispatch.Progress is { Error: 0, Reply.StatusCode: 200 } &&
        dispatch.Body.AsSpan().SequenceEqual(responseBody) && complete.Progress is { Error: 0 } &&
        backendCalls[httpWindowScenario] == 1, "Окно TCP доставило неверный запрос или повторило SOAP-вызов.");
    Console.WriteLine("RECEIVER_HTTP_UPLOAD_WINDOW=PASS");

    async Task<PullProgress?> SliceAsync(long part, string digest, int offset, byte[] body) =>
        (await SendFrameAsync(manifest.Id, start.Secret,
            new(PullExchangeProtocol.StoreSlice, part) { PartSha256 = digest, Offset = offset }, body, tcp: tcp)).Progress;

    async Task<PullProgress?> PartStatusAsync(long part, string digest) =>
        (await SendFrameAsync(manifest.Id, start.Secret,
            new(PullExchangeProtocol.PartStatus, part) { PartSha256 = digest }, [], tcp: tcp)).Progress;
}

async Task VerifyTransportSelectionAsync()
{
    foreach (string test in new[] { "HTTP", "UDP", "http-recheck" })
    {
        bool recheck = test == "http-recheck";
        Volatile.Write(ref transportDelay, test == "HTTP" ? 1 : recheck ? 3 : 2);
        int offset = frames.Count;
        string scenario = "transport-selection-" + test;
        // Проверяем порядок выбора транспорта с управляемыми задержками. Те же
        // зашифрованные команды принимает реальный обработчик шлюза, а скорость
        // сокета KCP проверяется отдельными сетевыми сценариями.
        var datagram = new SelectionDatagram((frame, token) => DispatchDatagramAsync(frame, udp.LocalEndpoint, token));
        using var exchange = new PullHttpExchange(endpoint, keys.ExportSigningSpki(), keys.ExportEncryptionSpki(),
            ExchangeProtocol.GatewayRole, settings.MaximumEnvelopeBytes, TimeSpan.FromSeconds(180), TimeSpan.FromSeconds(15),
            allowHttp: true, openDatagram: (_, _, _, _) => datagram);
        using var input = new MemoryStream(recheck ? recheckBody : selectionBody, writable: false);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var reply = await exchange.SendAsync(new(origin, "/soap?case=" + scenario, "POST",
            [new ExchangeHeader("Content-Type", "text/xml")]), input, input.Length, senderSpool, signer, cancellation.Token);
        var observed = frames.ToArray().Skip(offset).Where(item => item.Operation == PullExchangeProtocol.StorePart).ToArray();
        Require(reply is { Verified: true, StatusCode: 200 } && backendCalls[scenario] == 1,
            $"{scenario}: обмен не дошёл. HTTP {reply.StatusCode}. " + JsonSerializer.Serialize(observed));
        using var result = reply.OpenRead();
        using var returned = new MemoryStream();
        await result.CopyToAsync(returned, cancellation.Token);
        // Первая проба TCP медленнее KCP. После восьми подтверждений по KCP
        // следующая часть проверяет TCP ровно один раз и переключает остаток.
        var expectedTransports = recheck
            ? new[] { "UDP", "UDP", "HTTP", "UDP", "UDP", "UDP", "UDP", "UDP", "UDP", "UDP", "UDP", "HTTP", "HTTP", "HTTP" }
            : new[] { "UDP", "UDP", "HTTP", test, test, test, test };
        Require(observed.Select(item => item.Part).SequenceEqual(Enumerable.Range(0, expectedTransports.Length).Select(index => (long)index)) &&
            observed.Select(item => item.Transport).SequenceEqual(expectedTransports) &&
            (!recheck || datagram.Windows == 3) &&
            returned.ToArray().AsSpan().SequenceEqual(responseBody),
            $"{scenario}: выбран неверный транспорт, повторилась часть или изменилось тело. " + JsonSerializer.Serialize(observed));
        Console.WriteLine(JsonSerializer.Serialize(new { scenario, transports = expectedTransports, backendCalls = 1 }));
    }
    Volatile.Write(ref transportDelay, 0);
    Console.WriteLine("TRANSPORT_SELECTION_INTEGRATION=PASS");
}

async Task VerifyWindowRecoveryAsync()
{
    int offset = frames.Count;
    Volatile.Write(ref rejectRecoveryHttp, 1);
    InterruptedUploadWindow? datagram = null;
    try
    {
        using var exchange = new PullHttpExchange(endpoint, keys.ExportSigningSpki(), keys.ExportEncryptionSpki(),
            ExchangeProtocol.GatewayRole, settings.MaximumEnvelopeBytes, TimeSpan.FromSeconds(180), TimeSpan.FromSeconds(3),
            allowHttp: true, openDatagram: (host, port, id, secret) => datagram =
                new InterruptedUploadWindow(new PullUdpClient(host, port, id, secret)));
        using var input = new MemoryStream(selectionBody, writable: false);
        // Шесть полных частей по 256 КиБ при 30 датаграммах/с занимают около
        // 47 секунд. Оставляем время на повторы после отказа TCP и потери ACK.
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        using var result = await exchange.SendAsync(new(origin, "/soap?case=" + windowRecoveryScenario, "POST",
            [new ExchangeHeader("Content-Type", "text/xml")]), input, input.Length, senderSpool, signer, cancellation.Token);

        var observed = frames.ToArray().Skip(offset).ToArray();
        var stored = observed.Where(item => item.Operation == PullExchangeProtocol.StorePart && !item.Dropped).ToArray();
        var probes = observed.Where(item => item.Operation == PullExchangeProtocol.PartStatus && item.Transport == "UDP").ToArray();
        backendCalls.TryGetValue(windowRecoveryScenario, out int dispatches);
        Console.WriteLine(JsonSerializer.Serialize(new { result.StatusCode, result.Verified, dispatches, observed }));
        Require(result is { Verified: true, StatusCode: 200 } && datagram?.InterruptedWindows == 1 && dispatches == 1,
            "Потеря двух подтверждений окна не восстановилась по KCP.");
        Require(stored.Select(item => item.Part).SequenceEqual(Enumerable.Range(0, 7).Select(part => (long)part)) &&
            observed.Count(item => item is { Operation: PullExchangeProtocol.StorePart, Part: 2, Transport: "HTTP", Dropped: true }) == 1 &&
            stored[windowFirstPart] is { Transport: "UDP", NextPart: windowLastPart, Error: 0 } &&
            stored[windowLastPart] is { Transport: "UDP", NextPart: windowLastPart + 1, Error: 0 } &&
            observed.Select(item => item.TransferId).Distinct(StringComparer.Ordinal).Count() == 1,
            "Части окна не записаны ровно один раз в той же передаче.");
        Require(probes.Select(item => item.Part).SequenceEqual(new long[] { windowFirstPart, windowLastPart }) &&
            probes.All(item => item is { Error: 0, NextPart: windowLastPart + 1, BodyBytes: 0, ReplyBodyBytes: 0 } &&
                item.RequestedSha == Hash(selectionBody.AsSpan(checked((int)item.Part * partBytes), partBytes))),
            "KCP не сверил оба записанных чанка по точным хешам.");
        using var output = result.OpenRead();
        using var reply = new MemoryStream();
        await output.CopyToAsync(reply, cancellation.Token);
        Require(reply.ToArray().AsSpan().SequenceEqual(responseBody), "После восстановления изменился SOAP-ответ.");
        Console.WriteLine("RECEIVER_WINDOW_KCP_RECOVERY=PASS");
    }
    finally
    {
        Volatile.Write(ref rejectRecoveryHttp, 0);
    }
}

foreach (Scenario scenario in Enum.GetValues<Scenario>())
{
    mode = scenario;
    Volatile.Write(ref fault, 0);
    int offset = frames.Count;
    using var exchange = new PullHttpExchange(endpoint, keys.ExportSigningSpki(), keys.ExportEncryptionSpki(),
        ExchangeProtocol.GatewayRole, settings.MaximumEnvelopeBytes, TimeSpan.FromSeconds(180), TimeSpan.FromSeconds(15),
        allowHttp: true, openDatagram: (host, port, id, secret) => new PullUdpClient(host, port, id, secret));
    using var input = new MemoryStream(requestBody, writable: false);
    using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(45));
    using var result = await exchange.SendAsync(new(origin, "/soap?case=" + scenario, "POST",
        [new ExchangeHeader("Content-Type", "text/xml")]), input, input.Length, senderSpool, signer, cancellation.Token);
    if (!result.Verified && result.Length <= 512)
    {
        using var errorStream = result.OpenRead();
        using var errorReader = new StreamReader(errorStream);
        Console.WriteLine("CHECK_FAILURE=" + await errorReader.ReadToEndAsync());
        Console.WriteLine(JsonSerializer.Serialize(frames.ToArray().Skip(offset)));
    }
    Require(result is { Verified: true, StatusCode: 200 } && result.Length == responseBody.Length,
        $"{scenario} вернул HTTP {result.StatusCode}, Verified={result.Verified}.");
    using var replyStream = result.OpenRead();
    using var copy = new MemoryStream();
    await replyStream.CopyToAsync(copy);
    Require(copy.ToArray().AsSpan().SequenceEqual(responseBody) && backendCalls[scenario.ToString()] == 1,
        "Ответ SOAP отличается или приложение вызвано повторно.");

    var observed = frames.ToArray().Skip(offset).Where(item => item.Part == affectedPart &&
        item.Operation is PullExchangeProtocol.StorePart or PullExchangeProtocol.PartStatus).ToArray();
    int expectedNextPart = scenario == Scenario.Missing ? affectedPart : affectedPart + 1;
    int expectedProbeError = scenario == Scenario.Legacy ? 400 : 0;
    Require(observed.Length == (scenario == Scenario.Committed ? 2 : 3) &&
        observed[0] is { Transport: "UDP", Operation: PullExchangeProtocol.StorePart, Dropped: true } &&
        observed[0].BodyBytes == partBytes && observed[0].BodySha == partSha &&
        observed[0].NextPart == (scenario == Scenario.Missing ? null : affectedPart + 1) &&
        observed[1] is { Transport: "HTTP", Operation: PullExchangeProtocol.PartStatus, Dropped: false, BodyBytes: 0, ReplyBodyBytes: 0 } &&
        observed[1].RequestedSha == partSha && observed[1].NextPart == expectedNextPart &&
        observed[1].Error == expectedProbeError && observed[1].WireBytes < 256 &&
        observed.All(item => item.TransferId == observed[0].TransferId),
        "Неожиданная последовательность восстановления. " + JsonSerializer.Serialize(observed));
    if (scenario != Scenario.Committed)
    {
        Require(observed[2] is { Transport: "HTTP", Operation: PullExchangeProtocol.StorePart, Dropped: false, NextPart: affectedPart + 1 } &&
            observed[2].BodyBytes == partBytes && observed[2].BodySha == partSha,
            "Повтор StorePart потерял исходный чанк.");
    }
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        scenario = scenario.ToString(), fixtureBytes = requestBody.Length, fixtureSha256 = Hash(requestBody),
        http = result.StatusCode, backendCalls = backendCalls[scenario.ToString()], frames = observed,
    }));
}
mode = null;
Console.WriteLine("CHUNK_DEDUP_INTEGRATION=PASS");


byte[] intendedInline = "ok"u8.ToArray();
var badInline = new PullManifest(Guid.NewGuid().ToString("N"), intendedInline.Length, Hash(intendedInline));
var inlineDenied = await OfferAsync(badInline, "no"u8.ToArray());
Require(inlineDenied is { Error: 400, Secret.Length: 0, NextPart: 0, IntegrityNotice: not null },
    "Повреждённое встроенное тело не получило подтверждённый отказ.");
PullExchangeProtocol.VerifyIntegrityNotice(inlineDenied.IntegrityNotice!, badInline.Id,
    PullExchangeProtocol.RequestIntegrityFailed, receiverVerifier, senderKeyId);

var badUpload = new PullManifest(Guid.NewGuid().ToString("N"), requestBody.Length, new string('0', 64));
var badSession = await OfferAsync(badUpload, []);
Require(badSession is { Error: 0, Secret.Length: 32 }, "Манифест большого тела не принят.");
for (long part = 0; part < badUpload.PartCount; part++)
{
    var segment = requestBody.AsSpan(checked((int)part * partBytes), badUpload.GetPartLength(part)).ToArray();
    var stored = await SendFrameAsync(badUpload.Id, badSession.Secret, new(PullExchangeProtocol.StorePart, part), segment);
    Require(stored.Progress is { Error: 0 } && stored.Progress.NextPart == part + 1, "Часть не принята.");
}
var digestFailure = await WaitForFinalStatusAsync(badUpload.Id, badSession.Secret);
Require(digestFailure.Progress is { Error: 400, IntegrityNotice: not null, Reply: null },
    "Ошибочный SHA-256 собранного запроса не подтверждён.");
string digestNotice = digestFailure.Progress!.IntegrityNotice!;
PullExchangeProtocol.VerifyIntegrityNotice(digestNotice, badUpload.Id, PullExchangeProtocol.RequestIntegrityFailed,
    receiverVerifier, senderKeyId);
var repeatedStatus = await SendFrameAsync(badUpload.Id, badSession.Secret, new(PullExchangeProtocol.Status), []);
var repeatedOffer = await OfferAsync(badUpload, []);
Require(repeatedStatus.Progress?.IntegrityNotice == digestNotice &&
    repeatedOffer is { Error: 400, Secret.Length: 0, NextPart: 0 } && repeatedOffer.IntegrityNotice == digestNotice,
    "Повтор запроса не вернул сохранённое уведомление.");
var finishBadUpload = await SendFrameAsync(badUpload.Id, badSession.Secret, new(PullExchangeProtocol.Complete), []);
Require(finishBadUpload.Progress is { Error: 0 }, "Завершение отклонённой передачи не освободило сессию.");

var aborted = new PullManifest(Guid.NewGuid().ToString("N"), requestBody.Length, Hash(requestBody));
var abortSession = await OfferAsync(aborted, []);
var firstPart = await SendFrameAsync(aborted.Id, abortSession.Secret, new(PullExchangeProtocol.StorePart, 0),
    requestBody.AsSpan(0, partBytes).ToArray());
Require(firstPart.Progress is { Error: 0, NextPart: 1 }, "Первая часть тестовой передачи не записана.");
var abortCommand = new PullCommand(PullExchangeProtocol.AbortIntegrity);
byte[] wrongRecipient = Encoding.ASCII.GetBytes(PullExchangeProtocol.SignIntegrityNotice(aborted.Id,
    PullExchangeProtocol.ResponseIntegrityFailed, signer, senderKeyId));
var refusedAbort = await SendFrameAsync(aborted.Id, abortSession.Secret, abortCommand, wrongRecipient);
Require(refusedAbort.Status == 400 && refusedAbort.Progress is null, "Отказ с чужим получателем принят.");
byte[] signedAbort = Encoding.ASCII.GetBytes(PullExchangeProtocol.SignIntegrityNotice(aborted.Id,
    PullExchangeProtocol.ResponseIntegrityFailed, signer, receiverKeyId));
byte[] udpAbort = PullExchangeProtocol.SealFrame(aborted.Id, abortSession.Secret, PullExchangeProtocol.Pack(abortCommand, signedAbort));
Require(await receiver.DispatchUdpAsync(udpAbort, new IPEndPoint(IPAddress.Loopback, 12345), default, wanKeys) is null,
    "Запрещённое UDP-уведомление получило ответ.");
var beforeAbort = await SendFrameAsync(aborted.Id, abortSession.Secret, new(PullExchangeProtocol.PartStatus, 0)
    { PartSha256 = Hash(requestBody.AsSpan(0, partBytes)) }, []);
Require(beforeAbort.Progress is { Error: 0, NextPart: 1 }, "Недопустимый отказ остановил передачу.");
var acceptedAbort = await SendFrameAsync(aborted.Id, abortSession.Secret, abortCommand, signedAbort);
var duplicateAbort = await SendFrameAsync(aborted.Id, abortSession.Secret, abortCommand, signedAbort);
Require(acceptedAbort.Progress is { Error: 0, NextPart: 1 } && duplicateAbort.Status == 410 &&
    !replay.TryReserve(senderKeyId, aborted.Id, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 90),
    "Подписанный отказ не закрыл сеанс и резервирование повторов.");
string eventId = Guid.ParseExact(aborted.Id, "N").ToString();
int abortLogs = Directory.EnumerateFiles(journal, "connections-*.jsonl").SelectMany(File.ReadLines).Count(line =>
    line.Contains($"\"id\":\"{eventId}\"", StringComparison.Ordinal) &&
    line.Contains("\"outcome\":\"Rejected\"", StringComparison.Ordinal) &&
    line.Contains("\"rejectionReason\":\"InvalidEnvelope\"", StringComparison.Ordinal));
Require(abortLogs == 1 && !backendCalls.ContainsKey("receiver-integrity"),
    "Подписанный отказ записан неверно или прикладной вызов не был предотвращён.");
Console.WriteLine(JsonSerializer.Serialize(new
{
    inlineNotice = true, spoolNotice = true, retriesReuseNotice = true, wrongRecipient = refusedAbort.Status,
    udpAbortIgnored = true, signedAbort = acceptedAbort.Status, duplicateAbort = duplicateAbort.Status,
    abortLogs, backendCalls = 0
}));
Console.WriteLine("RECEIVER_INTEGRITY_INTEGRATION=PASS");

using var sliceHttp = new HttpClient();
int sliceBytes = PullExchangeProtocol.MaximumHttpSliceBytes;
var sliceManifest = new PullManifest(Guid.NewGuid().ToString("N"), requestBody.Length, Hash(requestBody));
var sliceOffer = SealOffer(sliceManifest, [], "/soap?case=receiver-slices", signer);
var sliceOffered = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, sliceOffer.Envelope);
var sliceStart = OpenOffer(sliceOffer, sliceOffered.Status, sliceOffered.Body);
Require(sliceStart is { Error: 0, Secret.Length: 32 }, "Передача порциями не открыта.");
int uploadedSlices = 0;
for (long part = 0; part < sliceManifest.PartCount; part++)
{
    int partLength = sliceManifest.GetPartLength(part);
    byte[] partBody = requestBody.AsSpan(checked((int)part * partBytes), partLength).ToArray();
    string digest = Hash(partBody);
    for (int offset = 0; offset < partLength;)
    {
        int length = Math.Min(sliceBytes, partLength - offset);
        byte[] portion = partBody.AsSpan(offset, length).ToArray();
        var command = new PullCommand(PullExchangeProtocol.StoreSlice, part) { Offset = offset, PartSha256 = digest };
        int next = offset + length;
        if (part == 0 && next == partLength)
        {
            byte[] badFinal = portion.ToArray();
            badFinal[^1] ^= 1;
            var rejected = await SendFrameAsync(sliceManifest.Id, sliceStart.Secret, command, badFinal, tcp: sliceHttp);
            Require(rejected.Progress is { Error: 409, NextPart: 0 }, "Ошибочный SHA-256 части не отклонён.");
        }
        var progress = await SendFrameAsync(sliceManifest.Id, sliceStart.Secret, command, portion, tcp: sliceHttp);
        Require(progress.Progress is { Error: 0 } && progress.Progress.NextOffset == next &&
            progress.Progress.NextPart == (next == partLength ? part + 1 : part),
            "Получатель неверно подтвердил смещение новой порции.");
        if (part == 0 && offset == 0)
        {
            var duplicate = await SendFrameAsync(sliceManifest.Id, sliceStart.Secret, command, portion, tcp: sliceHttp);
            byte[] altered = portion.ToArray();
            altered[0] ^= 1;
            var changed = await SendFrameAsync(sliceManifest.Id, sliceStart.Secret, command, altered, tcp: sliceHttp);
            var overlap = await SendFrameAsync(sliceManifest.Id, sliceStart.Secret,
                command with { Offset = sliceBytes / 2 }, portion, tcp: sliceHttp);
            Require(duplicate.Progress is { Error: 0, NextPart: 0 } && duplicate.Progress.NextOffset == next &&
                changed.Progress is { Error: 409, NextPart: 0 } && overlap.Progress is { Error: 409, NextPart: 0 },
                "Повтор порции, изменение байтов или пересечение смещений обработаны неверно.");
        }
        uploadedSlices++;
        offset = next;
    }
}
var slicedStatus = await WaitForFinalStatusAsync(sliceManifest.Id, sliceStart.Secret, tcp: sliceHttp);
Require(slicedStatus.Progress is { Error: 0, Reply.StatusCode: 200 } &&
    slicedStatus.Progress.Reply.Manifest.Length == slicedResponse.Length &&
    slicedStatus.Progress.Reply.Manifest.Sha256 == Hash(slicedResponse),
    "Манифест большого ответа не совпадает с ответом приложения.");
var replyManifest = slicedStatus.Progress!.Reply!.Manifest;
using var restoredResponse = new MemoryStream();
int fetchedSlices = 0;
for (long part = 0; part < replyManifest.PartCount; part++)
{
    int partLength = replyManifest.GetPartLength(part);
    for (int offset = 0; offset < partLength;)
    {
        int length = Math.Min(sliceBytes, partLength - offset);
        var command = new PullCommand(PullExchangeProtocol.FetchSlice, part) { Offset = offset, SliceLength = length };
        var fetched = await SendFrameAsync(sliceManifest.Id, sliceStart.Secret, command, [], allowBody: true, tcp: sliceHttp);
        Require(fetched.Progress is { Error: 0 } && fetched.Progress.NextPart == part &&
            fetched.Progress.NextOffset == offset + length && fetched.Body.Length == length,
            "Получена неверная порция большого ответа.");
        restoredResponse.Write(fetched.Body);
        fetchedSlices++;
        offset += length;
    }
}
var sliceCompleted = await SendFrameAsync(sliceManifest.Id, sliceStart.Secret, new(PullExchangeProtocol.Complete), [], tcp: sliceHttp);
Require(sliceCompleted.Progress is { Error: 0 } && backendCalls["receiver-slices"] == 1 &&
    restoredResponse.ToArray().AsSpan().SequenceEqual(slicedResponse),
    "Ответ после сборки не совпадает побайтно или приложение вызвано повторно.");
Console.WriteLine(JsonSerializer.Serialize(new { uploadedSlices, fetchedSlices, requestSha256 = sliceManifest.Sha256,
    responseSha256 = replyManifest.Sha256, backendCalls = 1 }));
Console.WriteLine("RECEIVER_SLICES_INTEGRATION=PASS");

var windowManifest = new PullManifest(Guid.NewGuid().ToString("N"), requestBody.Length, Hash(requestBody));
var windowOffer = SealOffer(windowManifest, [], "/soap?case=receiver-upload-window", signer);
var windowOffered = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, windowOffer.Envelope);
var windowStart = OpenOffer(windowOffer, windowOffered.Status, windowOffered.Body);
Require(windowStart is { Error: 0, NextPart: 0, Secret.Length: 32 }, "Окно отправки не удалось открыть.");
var capabilityCommand = new PullCommand(PullExchangeProtocol.UploadWindow);
byte[] udpCapability = PullExchangeProtocol.SealFrame(windowManifest.Id, windowStart.Secret,
    PullExchangeProtocol.Pack(capabilityCommand));
Require(await receiver.DispatchUdpAsync(udpCapability, new IPEndPoint(IPAddress.Loopback, 12346), default, wanKeys) is null,
    "Получатель ответил на запрос окна по UDP.");
var malformedWindow = await SendFrameAsync(windowManifest.Id, windowStart.Secret, capabilityCommand with { Part = 0 }, [],
    tcp: sliceHttp);
var capability = await SendFrameAsync(windowManifest.Id, windowStart.Secret, capabilityCommand, [], tcp: sliceHttp);
Require(malformedWindow.Progress is { Error: 400, UploadWindow: null } &&
    capability.Progress is { Error: 0, NextPart: 0, UploadWindow: 2 }, "Некорректное согласование окна.");

var windowDigests = new string[3];
Require(windowManifest.PartCount == windowDigests.Length, "Для проверки окна нужны три части.");
for (int part = 0; part < windowDigests.Length; part++)
{
    byte[] bytes = requestBody.AsSpan(part * partBytes, windowManifest.GetPartLength(part)).ToArray();
    windowDigests[part] = Hash(bytes);
    var store = await SendFrameAsync(windowManifest.Id, windowStart.Secret, new(PullExchangeProtocol.StorePart, part), bytes,
        tcp: sliceHttp);
    Require(store.Progress is { Error: 0 } && store.Progress.NextPart == part + 1, "Часть окна не записана.");
    if (part != 1)
        continue;

    var older = await ProbeWindowPartAsync(0, windowDigests[0]);
    var latest = await ProbeWindowPartAsync(1, windowDigests[1]);
    var altered = await ProbeWindowPartAsync(0, windowDigests[1]);
    Require(older is { Error: 0, NextPart: 2 } && latest is { Error: 0, NextPart: 2 } &&
        altered is { Error: 409, NextPart: 2 }, "Неверное подтверждение двух частей окна.");
}
var stale = await ProbeWindowPartAsync(0, windowDigests[0]);
var retained = await ProbeWindowPartAsync(1, windowDigests[1]);
Require(stale is { Error: 409, NextPart: 3 } && retained is { Error: 0, NextPart: 3 },
    "Окно подтвердило вытесненный хеш или потеряло предыдущее подтверждение.");
var windowDispatch = await WaitForFinalStatusAsync(windowManifest.Id, windowStart.Secret,
    allowBody: true, tcp: sliceHttp);
var windowComplete = await SendFrameAsync(windowManifest.Id, windowStart.Secret, new(PullExchangeProtocol.Complete), [],
    tcp: sliceHttp);
Require(windowDispatch.Progress is { Error: 0, Reply.StatusCode: 200 } &&
    windowDispatch.Body.AsSpan().SequenceEqual(responseBody) && windowComplete.Progress is { Error: 0 } &&
    backendCalls["receiver-upload-window"] == 1, "Запрос с подтверждением окна дошёл неверно или повторился.");
Console.WriteLine("RECEIVER_UPLOAD_WINDOW_INTEGRATION=PASS");

async Task<PullProgress?> ProbeWindowPartAsync(long part, string digest)
{
    var result = await SendFrameAsync(windowManifest.Id, windowStart.Secret, new(PullExchangeProtocol.PartStatus, part)
        { PartSha256 = digest }, [], tcp: sliceHttp);
    return result.Progress;
}

byte[] deniedInline = "<Request/>"u8.ToArray();
var deniedManifest = new PullManifest(Guid.NewGuid().ToString("N"), deniedInline.Length, Hash(deniedInline));
using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var unknownOffer = SealOffer(deniedManifest, deniedInline, "/soap?case=receiver-access-untrusted", stranger);
var deniedUnknown = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, unknownOffer.Envelope);
Require(deniedUnknown is { Status: 403, Aborted: false, Body.Length: 0 },
    "Обработчик принял запрос от незарегистрированного ключа.");
var offRouteOffer = SealOffer(deniedManifest, deniedInline, "/other?case=receiver-access-route", signer);
var deniedRoute = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, offRouteOffer.Envelope);
Require(deniedRoute is { Status: 400, Aborted: false, Body.Length: 0 },
    "Разрешённый шлюз получил доступ к пути вне маршрута.");

var replayManifest = new PullManifest(Guid.NewGuid().ToString("N"), requestBody.Length, Hash(requestBody));
var replayOffer = SealOffer(replayManifest, [], "/soap?case=receiver-access-replay", signer);
var firstOffer = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, replayOffer.Envelope);
var replayStart = OpenOffer(replayOffer, firstOffer.Status, firstOffer.Body);
Require(replayStart is { Error: 0, NextPart: 0, Secret.Length: 32 }, "Разрешённый шлюз не открыл передачу.");
var replayDenied = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, replayOffer.Envelope);
Require(replayDenied is { Status: 409, Aborted: false, Body.Length: 0 } &&
    !backendCalls.ContainsKey("receiver-access-replay"), "Побайтный повтор подписанного предложения принят.");
for (long part = 0; part < replayManifest.PartCount; part++)
{
    byte[] segment = requestBody.AsSpan(checked((int)part * partBytes), replayManifest.GetPartLength(part)).ToArray();
    var stored = await SendFrameAsync(replayManifest.Id, replayStart.Secret, new(PullExchangeProtocol.StorePart, part), segment);
    Require(stored.Progress is { Error: 0 } && stored.Progress.NextPart == part + 1, "Часть разрешённой передачи не принята.");
}
var dispatched = await WaitForFinalStatusAsync(replayManifest.Id, replayStart.Secret, allowBody: true);
Require(dispatched.Progress is { Error: 0, Reply.StatusCode: 200 } &&
    dispatched.Body.AsSpan().SequenceEqual(responseBody) && backendCalls["receiver-access-replay"] == 1,
    "Разрешённый запрос не дошёл ровно один раз.");
var completedReplay = await SendFrameAsync(replayManifest.Id, replayStart.Secret, new(PullExchangeProtocol.Complete), []);
Require(completedReplay.Progress is { Error: 0 }, "Не удалось закрыть разрешённую передачу.");

var revokeManifest = new PullManifest(Guid.NewGuid().ToString("N"), requestBody.Length, Hash(requestBody));
var revokeOffer = SealOffer(revokeManifest, [], "/soap?case=receiver-access-revoked", signer);
var revokeReply = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, revokeOffer.Envelope);
var revokeStart = OpenOffer(revokeOffer, revokeReply.Status, revokeReply.Body);
Require(revokeStart is { Error: 0, Secret.Length: 32 }, "Невозможно проверить отзыв доступа к открытой передаче.");
string signerFingerprint = "SHA256:" + Convert.ToHexString(SHA256.HashData(signerPublic));
Require(db.Add([signerFingerprint]) == 1, "Ключ не внесён в чёрный список.");
var blockedOffer = SealOffer(deniedManifest, deniedInline, "/soap?case=receiver-access-blocked", signer);
var deniedBlocked = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, blockedOffer.Envelope);
byte[] activeFrame = PullExchangeProtocol.SealFrame(revokeManifest.Id, revokeStart.Secret,
    PullExchangeProtocol.Pack(new PullCommand(PullExchangeProtocol.StorePart, 0), requestBody.AsSpan(0, partBytes)));
var deniedActive = await CallEndpointAsync(PullExchangeProtocol.FrameMediaType, activeFrame);
int blockedEvents = Directory.EnumerateFiles(journal, "connections-*.jsonl").SelectMany(File.ReadLines).Count(line =>
    line.Contains("\"outcome\":\"Blocked\"", StringComparison.Ordinal) &&
    line.Contains("\"rejectionReason\":\"Blocklisted\"", StringComparison.Ordinal) &&
    line.Contains($"\"fingerprint\":\"{signerFingerprint}\"", StringComparison.Ordinal));
Require(deniedBlocked is { Aborted: true, Body.Length: 0 } && deniedActive is { Aborted: true, Body.Length: 0 } &&
    !receiver.IsUdpAdmitted(revokeManifest.Id, wanKeys) && blockedEvents == 2 &&
    backendCalls.Keys.Where(key => key.StartsWith("receiver-access-", StringComparison.Ordinal))
        .SequenceEqual(["receiver-access-replay"]),
    "Отозванный или неизвестный ключ дошёл до приложения либо отзыв не отражён в журнале.");
Console.WriteLine(JsonSerializer.Serialize(new
{
    unknownSigner = deniedUnknown.Status, deniedRoute = deniedRoute.Status, repeatedOffer = replayDenied.Status,
    blockedOfferAborted = deniedBlocked.Aborted, activeTransferAborted = deniedActive.Aborted,
    blockedEvents, authorizedBackendCalls = backendCalls["receiver-access-replay"], unauthorizedBackendCalls = 0
}));
Console.WriteLine("RECEIVER_ACCESS_INTEGRATION=PASS");

async Task<PullStart> OfferAsync(PullManifest manifest, byte[] inline)
{
    var offer = SealOffer(manifest, inline, "/soap?case=receiver-integrity", signer);
    var result = await CallEndpointAsync(PullExchangeProtocol.OfferMediaType, offer.Envelope);
    return OpenOffer(offer, result.Status, result.Body);
}

SealedOffer SealOffer(PullManifest manifest, byte[] inline, string target, ECDsa offerSigner)
{
    string id = Guid.NewGuid().ToString("N");
    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    byte[] replyKey = ExchangeProtocol.CreateReplyKey();
    string envelope = protocol.SealRequest(new(origin, target, "POST",
        [new ExchangeHeader("Content-Type", "text/xml")], PullExchangeProtocol.Pack(manifest, inline), replyKey),
        ExchangeProtocol.GatewayRole, id, now, now + 90, offerSigner,
        CompactJose.GetKeyId(offerSigner.ExportSubjectPublicKeyInfo()), recipient,
        CompactJose.GetKeyId(receiverEncryptionPublic));
    return new(id, Encoding.ASCII.GetBytes(envelope), replyKey);
}

PullStart OpenOffer(SealedOffer offer, int status, byte[] response)
{
    Require(status == 200, "Ответ на предложение не защищён.");
    var opened = protocol.OpenReply(Encoding.ASCII.GetString(response), offer.Id, Encoding.ASCII.GetString(offer.Envelope),
        offer.ReplyKey, receiverVerifier, receiverKeyId);
    var start = PullExchangeProtocol.Unpack<PullStart>(opened.Body, out byte[] body);
    Require(body.Length == 0, "Получено неожиданное тело ответа.");
    return start;
}

async Task<(int Status, PullProgress? Progress, byte[] Body)> WaitForFinalStatusAsync(string id, byte[] secret,
    bool allowBody = false, HttpClient? tcp = null)
{
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    while (true)
    {
        var status = await SendFrameAsync(id, secret, new(PullExchangeProtocol.Status), [],
            allowBody, tcp).WaitAsync(deadline.Token);
        if (status.Progress is not { Processing: true } progress)
            return status;

        Require(progress is { Error: 0, Reply: null } && status.Body.Length == 0,
            "Промежуточный статус содержит прикладной результат.");
        await Task.Delay(20, deadline.Token);
    }
}

async Task<(int Status, PullProgress? Progress, byte[] Body)> SendFrameAsync(string id, byte[] secret, PullCommand command,
    byte[] body, bool allowBody = false, HttpClient? tcp = null)
{
    byte[] frame = PullExchangeProtocol.SealFrame(id, secret, PullExchangeProtocol.Pack(command, body));
    int status;
    byte[] wire;
    if (tcp is null)
    {
        var result = await CallEndpointAsync(PullExchangeProtocol.FrameMediaType, frame);
        (status, wire) = (result.Status, result.Body);
    }
    else
    {
        using var content = new ByteArrayContent(frame);
        content.Headers.ContentType = new(PullExchangeProtocol.FrameMediaType);
        using var response = await tcp.PostAsync(endpoint, content);
        status = (int)response.StatusCode;
        wire = await response.Content.ReadAsByteArrayAsync();
    }
    if (status != 200)
        return (status, null, wire);
    byte[] opened = PullExchangeProtocol.OpenFrame(id, secret, wire, PullExchangeProtocol.ReadNonce(frame));
    var progress = PullExchangeProtocol.Unpack<PullProgress>(opened, out byte[] reply);
    Require(allowBody || reply.Length == 0, "Ответ содержит неожиданное прикладное тело.");
    return (status, progress, reply);
}

async Task<(int Status, byte[] Body, bool Aborted)> CallEndpointAsync(string type, byte[] body)
{
    using var input = new MemoryStream(body, writable: false);
    using var output = new MemoryStream();
    var context = new DefaultHttpContext { RequestServices = receiverHost.Services };
    var lifetime = new FixtureRequestLifetime();
    context.Features.Set<IHttpRequestLifetimeFeature>(lifetime);
    context.Connection.RemoteIpAddress = IPAddress.Loopback;
    context.Request.ContentType = type;
    context.Request.ContentLength = body.Length;
    context.Request.Body = input;
    context.Response.Body = output;
    var result = await receiver.ExchangeAsync(context, wanKeys, udp.LocalEndpoint.Port);
    await result.ExecuteAsync(context);
    return (context.Response.StatusCode, output.ToArray(), lifetime.Aborted);
}

ObservedCommand ReadCommand(string id, byte[] frame)
{
    byte[] secret = receiver.TryCopyUdpSecret(id, wanKeys) ?? throw new InvalidOperationException("Сессия прогона недоступна.");
    byte[] plaintext = [];
    byte[] body = [];
    try
    {
        plaintext = PullExchangeProtocol.OpenFrame(id, secret, frame);
        var command = PullExchangeProtocol.Unpack<PullCommand>(plaintext, out body);
        return new(command, body.Length, Hash(body));
    }
    finally
    {
        CryptographicOperations.ZeroMemory(secret);
        CryptographicOperations.ZeroMemory(plaintext);
        CryptographicOperations.ZeroMemory(body);
    }
}

void Observe(string transport, string id, byte[] frame, byte[]? reply, ObservedCommand seen, bool dropped)
{
    if (seen.Command.Operation is not (PullExchangeProtocol.StorePart or PullExchangeProtocol.PartStatus))
        return;
    long? nextPart = null;
    int? error = null;
    int? replyBodyBytes = null;
    if (reply is not null)
    {
        byte[] secret = receiver.TryCopyUdpSecret(id, wanKeys) ?? throw new InvalidOperationException("Сессия прогона закрылась.");
        byte[] plaintext = [];
        byte[] body = [];
        try
        {
            plaintext = PullExchangeProtocol.OpenFrame(id, secret, reply, PullExchangeProtocol.ReadNonce(frame));
            var progress = PullExchangeProtocol.Unpack<PullProgress>(plaintext, out body);
            Require(!progress.Processing && progress.Reply is null, "Получен неожиданный статус чанка.");
            nextPart = progress.NextPart;
            error = progress.Error;
            replyBodyBytes = body.Length;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(body);
        }
    }
    frames.Enqueue(new(transport, id, seen.Command.Operation, seen.Command.Part, seen.BodyBytes, seen.BodySha,
        seen.Command.PartSha256, frame.Length, nextPart, error, replyBodyBytes, dropped));
}

static WebApplication Host()
{
    var builder = WebApplication.CreateSlimBuilder();
    builder.Logging.ClearProviders();
    builder.Logging.AddSimpleConsole();
    builder.Logging.SetMinimumLevel(LogLevel.Warning);
    builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0,
        listener => listener.Protocols = HttpProtocols.Http1));
    return builder.Build();
}

static string Hash(ReadOnlySpan<byte> bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));

static void Require(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}

enum Scenario { Committed, Missing, Legacy }

sealed record HybridDatagramFault(string TransferId, bool Commit)
{
    public TaskCompletionSource TcpPrefixStaged { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource Interrupted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
}

sealed class SelectionDatagram(Func<byte[], CancellationToken, Task<byte[]?>> dispatch) : IPullDatagramExchange
{
    public int Windows { get; private set; }
    public bool SupportsUploadWindow => true;

    public async Task<byte[]> ExchangeAsync(byte[] frame, CancellationToken cancellationToken) =>
        await dispatch(frame, cancellationToken) ?? throw new IOException("Шлюз не ответил на тестовую UDP-команду.");

    public async Task ExchangeUploadWindowAsync(IReadOnlyList<byte[]> frames, Action<int, byte[]> onReply,
        Action observeProgress, CancellationToken token)
    {
        Windows++;
        for (int i = 0; i < frames.Count; i++)
        {
            onReply(i, await ExchangeAsync(frames[i], token));
            observeProgress();
        }
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

sealed class InterruptedUploadWindow(PullUdpClient client) : IPullDatagramExchange
{
    public int InterruptedWindows { get; private set; }
    public bool ReceivedReplyProgress => client.ReceivedReplyProgress;
    public bool SupportsUploadWindow => client.SupportsUploadWindow;

    public Task<byte[]> ExchangeAsync(byte[] frame, CancellationToken cancellationToken) =>
        client.ExchangeAsync(frame, cancellationToken);

    public Task<byte[]> ExchangeAsync(byte[] frame, CancellationToken cancellationToken, Action observeProgress) =>
        client.ExchangeAsync(frame, cancellationToken, observeProgress);

    public Task ExchangeUploadWindowAsync(IReadOnlyList<byte[]> frames, Action<int, byte[]> onReply,
        Action observeProgress, CancellationToken token)
    {
        if (InterruptedWindows != 0)
            return client.ExchangeUploadWindowAsync(frames, onReply, observeProgress, token);

        // Оба ACK уже сформированы настоящим получателем. Не отдаём их
        // отправителю и роняем сокет через обычный обработчик отказа окна.
        return client.ExchangeUploadWindowAsync(frames, (index, response) =>
        {
            CryptographicOperations.ZeroMemory(response);
            if (index != frames.Count - 1)
                return;
            InterruptedWindows++;
            throw new IOException("В тестовом окне потеряны оба подтверждения.");
        }, observeProgress, token);
    }

    public ValueTask DisposeAsync() => client.DisposeAsync();
}

sealed class FixtureRequestLifetime : IHttpRequestLifetimeFeature
{
    public CancellationToken RequestAborted { get; set; }
    public bool Aborted { get; private set; }
    public void Abort() => Aborted = true;
}
sealed record SealedOffer(string Id, byte[] Envelope, byte[] ReplyKey);
sealed record ObservedCommand(PullCommand Command, int BodyBytes, string BodySha);
sealed record Observation(string Transport, string TransferId, string Operation, long Part, int BodyBytes, string BodySha,
    string? RequestedSha, int WireBytes, long? NextPart, int? Error, int? ReplyBodyBytes, bool Dropped);
