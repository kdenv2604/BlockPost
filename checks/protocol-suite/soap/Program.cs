using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml;
using BlockPost;
using BlockPost.Administration;
using BlockPost.Exchange;
using BlockPost.Installation;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Server.Kestrel.Core;

if (args.Length != 2 || !Path.IsPathFullyQualified(args[0]) || !Path.IsPathFullyQualified(args[1]))
    throw new ArgumentException("Укажите абсолютные пути каталога прогона и библиотеки SQLite.");
const int KiB = 1024;
const int MiB = 1024 * KiB;
const int expectedPartSize = 256 * KiB;
const int parallelUploads = 2;
const long parallelRequestBytes = 100L * MiB;
const string origin = "https://zayavki.invalid";
const string backendAuthority = "private-zayavki.test:500";
const string soapNamespace = "http://schemas.xmlsoap.org/soap/envelope/";
const string fixtureNamespace = "urn:blockpost:synthetic";
Require(PullSpool.PartBytes == expectedPartSize && PullExchangeProtocol.Profile == "blockpost-pull-v5",
    "Кандидат должен использовать части 256 КиБ и согласованный подписанный профиль.");
var scratch = Directory.CreateDirectory(Path.Combine(args[0], Guid.NewGuid().ToString("N"))).FullName;
Console.WriteLine("CHECK_RUN=" + scratch);
var source = MakeInstallation("source");
var destination = MakeInstallation("destination");
var senderDb = MakeExchangeDatabase(source);
var receiverDb = MakeExchangeDatabase(destination);
var sourceLimits = new TransferLimits(senderDb.OpenTransferLimitStore(source.Id), parallelUploads, configuredQueueMaximum: 0);
var destinationLimits = new TransferLimits(receiverDb.OpenTransferLimitStore(destination.Id), parallelUploads, configuredQueueMaximum: 0);
await CheckQueueAsync();
var replay = receiverDb.OpenReplayStore(destination.Id);
var learning = receiverDb.OpenLearningStore(destination.Id);
var senderSpool = new PullSpool(Path.Combine(source.Data, "spool"), 512L * MiB);
var receiverSpool = new PullSpool(Path.Combine(destination.Data, "spool"), 512L * MiB);
using var sourceKeys = source.Setup.Keys().Load();
using var destinationKeys = destination.Setup.Keys().Load();

var bothUploadsVerified = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
var releaseParallelReplies = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
int parallelArrived = 0;
int observeProcessing = 0;
int processingStatuses = 0;
var fixtures = new[]
{
    Scenario("exact-chunk", expectedPartSize, expectedPartSize, 11),
    Scenario("over-chunk", expectedPartSize + 1, expectedPartSize + 1, 21),
    Scenario("processing", expectedPartSize + 1, 8 * KiB, 31),
    Scenario("parallel-a", parallelRequestBytes, 512 * KiB + 1, 41),
    Scenario("parallel-b", parallelRequestBytes, MiB + 11, 51),
    Scenario("busy-probe", 8 * KiB, 8 * KiB, 61),
    Scenario("peer-busy-deferred", expectedPartSize + 1, 8 * KiB, 71),
    Scenario("peer-busy-ready", 8 * KiB, 8 * KiB, 81),
    Scenario("peer-busy-exhausted", 8 * KiB, 8 * KiB, 91)
}.ToDictionary(scenario => scenario.Id, StringComparer.Ordinal);
SoapFixture[] parallelFixtures = fixtures.Values.Where(fixture => fixture.IsParallel).ToArray();
Require(parallelFixtures.Length == parallelUploads && parallelFixtures.All(fixture => fixture.Request.Bytes == parallelRequestBytes) &&
    parallelFixtures.Select(fixture => fixture.Request.Sha256).Distinct(StringComparer.Ordinal).Count() == parallelUploads,
    "Для параллельной проверки нужны два разных тела ровно по 100 МиБ.");

await using var backend = Host();
backend.Run(async context =>
{
    string id = context.Request.Query["id"].ToString();
    if (context.Request.Method != "POST" || context.Request.Path != "/soap" || context.Request.Host.Value != backendAuthority ||
        context.Request.Headers["SOAPAction"].ToString() != "\"urn:blockpost:synthetic#Submit\"" ||
        !fixtures.TryGetValue(id, out var fixture) || context.Request.ContentLength != fixture.Request.Bytes)
    {
        context.Response.StatusCode = 422;
        return;
    }

    if (Interlocked.Increment(ref fixture.Dispatches) != 1)
        throw new InvalidOperationException("Повторный вызов backend для одного XML.");
    fixture.BackendRequestSha = await VerifySoapAsync(context.Request.Body, fixture.Request,
        fixture.Id, "Submit", context.RequestAborted);
    if (fixture.IsParallel)
    {
        if (Interlocked.Increment(ref parallelArrived) == parallelUploads)
            bothUploadsVerified.SetResult();
        // Держим оба ответа до проверки отказа третьему запросу при занятых слотах.
        await releaseParallelReplies.Task.WaitAsync(TimeSpan.FromSeconds(12), context.RequestAborted);
    }
    else if (fixture.Id == "processing")
        await Task.Delay(TimeSpan.FromSeconds(4), context.RequestAborted);
    context.Response.ContentType = "text/xml; charset=utf-8";
    context.Response.ContentLength = fixture.Response.Bytes;
    await using var file = File.OpenRead(fixture.Response.Path);
    await file.CopyToAsync(context.Response.Body, context.RequestAborted);
});
await backend.StartAsync();
var routes = new HttpRouteDefinition[]
{
    new(origin, "127.0.0.1", new Uri(backend.Urls.Single()).Port) { UpstreamAuthority = backendAuthority, AllowedPath = "/soap" }
};
var trustPath = Path.Combine(destination.Data, "trust.json");
File.WriteAllBytes(trustPath, CompactJose.Serialize(new GatewayTrustEntry[]
{
    new(Convert.ToBase64String(sourceKeys.ExportSigningSpki()), ExchangeProtocol.GatewayRole, [origin], "fixture")
}));
var exchangeSettings = new GatewayExchangeSettings(null, null, null, Path.Combine(destination.Data, "exchange.sqlite"),
    args[1], trustPath, 2 * MiB, 2 * MiB, 180, 5, 15, routes, [], 4, 2048);
var routeTable = new HttpRouteTable(routes);
Require(!routeTable.TryResolve(origin, "/soap/other", out _) && !routeTable.TryResolve(origin, "/%73oap", out _) &&
    !routeTable.TryResolve("https://" + backendAuthority, "/soap", out _), "Маршрут принял чужой путь или внутреннее имя.");
var trust = new GatewayTrustRegistry(trustPath, routeTable, new TcpRouteTable([]));
using var upstream = new AstraUpstream(routeTable, exchangeSettings.MaximumBodyBytes);
using var receiver = new GatewayPullEndpoint(destination.Setup, trust, receiverDb, replay, upstream, receiverSpool,
    destinationLimits, TimeSpan.FromSeconds(180), destination.Id, exchangeSettings, learning);
var regular = new GatewayExchangeEndpoint(destination.Setup, trust, receiverDb, replay, upstream,
    new ExchangeProtocol(new CompactJose(exchangeSettings.MaximumEnvelopeBytes)), destination.Id,
    exchangeSettings.MaximumEnvelopeBytes, exchangeSettings.MaximumLifetimeSeconds, exchangeSettings.AllowedClockSkewSeconds,
    TimeSpan.FromSeconds(exchangeSettings.UpstreamTimeoutSeconds), learning);
var offers = new ConcurrentQueue<long>();
var frames = new ConcurrentQueue<(long Request, long Reply)>();
var wanKeys = new GatewayWanSettings(Path.Combine(scratch, "wan", "wan.sock"),
    ["SHA256:" + Convert.ToHexString(SHA256.HashData(sourceKeys.ExportSigningSpki()))]).ReadSigningKeyIds();
await using var receiverHost = Host();
receiverHost.Run(async context =>
{
    if (context.Request.Method != "POST" || context.Request.Path != "/blockpost/v1/exchange")
    {
        context.Response.StatusCode = 404;
        return;
    }
    long incomingBytes = context.Request.ContentLength ?? -1;
    if (Volatile.Read(ref observeProcessing) != 0 && context.Request.ContentType == PullExchangeProtocol.FrameMediaType)
    {
        Require(incomingBytes is > 0 and <= PullExchangeProtocol.FrameBytes, "Некорректный размер HTTP-кадра.");
        byte[] wire = new byte[checked((int)incomingBytes)];
        await context.Request.Body.ReadExactlyAsync(wire, context.RequestAborted);
        using var buffered = new MemoryStream(wire, writable: false);
        context.Request.Body = buffered;
        string id = PullExchangeProtocol.ReadTransferId(wire);
        byte[] secret = receiver.TryCopyUdpSecret(id, wanKeys) ?? throw new InvalidOperationException("Нет тестовой Pull-сессии.");
        try
        {
            long statusStarted = Stopwatch.GetTimestamp();
            var observed = await receiver.ExchangeAsync(context, wanKeys);
            var statusElapsed = Stopwatch.GetElapsedTime(statusStarted);
            if (observed is FileContentHttpResult reply)
            {
                byte[] plain = PullExchangeProtocol.OpenFrame(id, secret, reply.FileContents.Span, PullExchangeProtocol.ReadNonce(wire));
                try
                {
                    var progress = PullExchangeProtocol.Unpack<PullProgress>(plain, out byte[] body);
                    try
                    {
                        if (progress.Processing)
                        {
                            Require(progress is { Error: 0, Reply: null, NextPart: 2 } && body.Length == 0,
                                "Статус обработки содержал результат до завершения SOAP.");
                            Require(statusElapsed < TimeSpan.FromSeconds(2),
                                $"BlockPost задержал промежуточный статус на {statusElapsed.TotalMilliseconds:F0} мс.");
                            Interlocked.Increment(ref processingStatuses);
                        }
                    }
                    finally { CryptographicOperations.ZeroMemory(body); }
                }
                finally { CryptographicOperations.ZeroMemory(plain); }
                frames.Enqueue((incomingBytes, reply.FileContents.Length));
            }
            await observed.ExecuteAsync(context);
        }
        finally { CryptographicOperations.ZeroMemory(secret); }
        return;
    }
    var result = context.Request.ContentType is PullExchangeProtocol.OfferMediaType or PullExchangeProtocol.FrameMediaType
        ? await receiver.ExchangeAsync(context, wanKeys) : await regular.Exchange(context, wanKeys);
    if (context.Request.ContentType == PullExchangeProtocol.OfferMediaType)
        offers.Enqueue(incomingBytes);
    else if (context.Request.ContentType == PullExchangeProtocol.FrameMediaType)
        frames.Enqueue((incomingBytes, result is FileContentHttpResult file ? file.FileContents.Length : -1));
    await result.ExecuteAsync(context);
});
await receiverHost.StartAsync();
var endpoint = new Uri(new Uri(receiverHost.Urls.Single()), "/blockpost/v1/exchange");
using (var probe = new HttpClient(new HttpClientHandler { UseProxy = false }))
{
    foreach (string oldMime in new[]
    {
        "application/vnd.blockpost.pull+jose", "application/vnd.blockpost.pull",
        "application/vnd.blockpost.pull.v2+jose", "application/vnd.blockpost.pull.v2",
        "application/vnd.blockpost.pull.v3+jose", "application/vnd.blockpost.pull.v3",
        "application/vnd.blockpost.pull.v4+jose", "application/vnd.blockpost.pull.v4"
    })
    {
        using var old = new ByteArrayContent([1]);
        old.Headers.ContentType = MediaTypeHeaderValue.Parse(oldMime);
        using var rejected = await probe.PostAsync(endpoint, old);
        Require(rejected.StatusCode == HttpStatusCode.UnsupportedMediaType &&
            fixtures.Values.All(fixture => fixture.Dispatches == 0), "Старый MIME дошёл до прикладного сервера.");
    }

    // Подмена только HTTP Content-Type не должна обойти проверку подписанного профиля.
    var fixture = fixtures["exact-chunk"];
    var jose = new CompactJose(exchangeSettings.MaximumEnvelopeBytes);
    var currentControl = PullExchangeProtocol.CreateControlProtocol(exchangeSettings.MaximumEnvelopeBytes);
    string senderId = CompactJose.GetKeyId(sourceKeys.ExportSigningSpki());
    string recipientId = CompactJose.GetKeyId(destinationKeys.ExportEncryptionSpki());
    string requestId = ExchangeProtocol.CreateRequestId();
    long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
    var manifest = new PullManifest(requestId, fixture.Request.Bytes, fixture.Request.Sha256);
    byte[] packed = PullExchangeProtocol.Pack(manifest, File.ReadAllBytes(fixture.Request.Path));
    byte[] replyKey = ExchangeProtocol.CreateReplyKey();
    string currentOffer;
    try
    {
        currentOffer = currentControl.SealRequest(new(origin, $"/soap?id={fixture.Id}", "POST", [], packed, replyKey),
            ExchangeProtocol.GatewayRole, requestId, now, now + 60, sourceKeys.SigningKey, senderId,
            destinationKeys.DecryptionKey, recipientId);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(packed);
        CryptographicOperations.ZeroMemory(replyKey);
    }
    var envelope = currentControl.VerifyRequest(currentOffer, sourceKeys.SigningKey, senderId, recipientId, now, 180, 5);
    string oldOffer = jose.Sign(CompactJose.Serialize(envelope with { Profile = "blockpost-pull-v4" }),
        sourceKeys.SigningKey, senderId);
    using var mismatched = new ByteArrayContent(Encoding.ASCII.GetBytes(oldOffer));
    mismatched.Headers.ContentType = MediaTypeHeaderValue.Parse(PullExchangeProtocol.OfferMediaType);
    using var rejectedProfile = await probe.PostAsync(endpoint, mismatched);
    Require(rejectedProfile.StatusCode == HttpStatusCode.BadRequest &&
        fixtures.Values.All(fixture => fixture.Dispatches == 0), "Прежний подписанный профиль дошёл до прикладного сервера.");
}
Console.WriteLine("PULL_V1_V2_V3_V4_MIME_REJECTED=415");
Console.WriteLine("PULL_V4_PROFILE_REJECTED_WITH_V5_MIME=400");
var relaySettings = CompactJose.Deserialize<LocalRelaySettings>(CompactJose.Serialize(new
{
    socketPath = Path.Combine(scratch, "relay", "relay.sock"),
    allowedSources = new[] { "127.0.0.1" },
    peers = new LocalRelayPeer[]
    {
        new("fixture", endpoint.AbsoluteUri, Convert.ToBase64String(destinationKeys.ExportSigningSpki()),
            Convert.ToBase64String(destinationKeys.ExportEncryptionSpki()), AllowHttp: true)
    },
    routes = new LocalRelayRoute[] { new("fixture", origin) }
}));
using var relay = new LocalRelayEndpoint(relaySettings, exchangeSettings, () => senderSpool);
await using var relayHost = Host();
relayHost.Run(context =>
{
    // Локальный fixture воспроизводит то, что доверенный nginx передаёт
    // через Unix-сокет. Прикладной relay и обе стороны Pull остаются настоящими.
    context.Connection.RemoteIpAddress = null;
    context.Request.Headers["X-Forwarded-For"] = "127.0.0.1";
    return relay.SendAsync(context, source.Setup, () => sourceLimits);
});
await relayHost.StartAsync();
using var http = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
{
    BaseAddress = new Uri(relayHost.Urls.Single()),
    Timeout = TimeSpan.FromMinutes(4)
};

await CheckGroup("inline-256k", [fixtures["exact-chunk"]]);
await CheckGroup("multipart-256k-plus-one", [fixtures["over-chunk"]]);
Require(PullExchangeProtocol.ProcessingDeadline == TimeSpan.FromMinutes(1) &&
    PullExchangeProtocol.ProcessingPollInterval == TimeSpan.FromSeconds(5), "Неверные сроки ожидания SOAP-результата.");
Volatile.Write(ref observeProcessing, 1);
await CheckGroup("processing-status", [fixtures["processing"]]);
Volatile.Write(ref observeProcessing, 0);
Require(processingStatuses > 0, "Нет защищённого промежуточного статуса обработки.");
Console.WriteLine($"PULL_SOAP_PROCESSING_STATUS=PASS count={processingStatuses}");
await CheckGroup("parallel-two-by-100mib", parallelFixtures, whileActive: CheckBusyAsync);
Require(parallelArrived == parallelUploads && bothUploadsVerified.Task.IsCompletedSuccessfully,
    "Backend не подтвердил оба одновременных запроса.");
using (var releaseDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
    while (sourceLimits.Read().Active != 0 || destinationLimits.Read().Active != 0)
        await Task.Delay(20, releaseDeadline.Token);
await CheckPeerBusyAsync();
Console.WriteLine("PULL_SOAP_256_CHECK=PASS");

async Task CheckBusyAsync(CancellationToken token)
{
    try
    {
        await bothUploadsVerified.Task.WaitAsync(TimeSpan.FromMinutes(3), token);
        Require(sourceLimits.Read() == (parallelUploads, parallelUploads, 0, 0) &&
            destinationLimits.Read() == (parallelUploads, parallelUploads, 0, 0), "На обоих шлюзах должны быть заняты два слота.");
        int beforeOffers = offers.Count;
        using var request = CreateRequest(fixtures["busy-probe"]);
        using var reply = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token);
        Require(reply.StatusCode == HttpStatusCode.ServiceUnavailable && offers.Count == beforeOffers &&
            fixtures["busy-probe"].Dispatches == 0, "Третий запрос не получил 503 до входа в защищённый обмен.");
        Console.WriteLine("PULL_SOAP_CONCURRENCY=PASS active=2 third_http=503 third_backend_calls=0");
    }
    finally { releaseParallelReplies.TrySetResult(); }
}

async Task CheckPeerBusyAsync()
{
    var busy = MakeInstallation("busy-destination");
    var busyDatabase = MakeExchangeDatabase(busy);
    var busyLimits = new TransferLimits(busyDatabase.OpenTransferLimitStore(busy.Id), configuredMaximum: 2);
    // Второй слот свободен: отказ должен возникнуть из-за активной отправки.
    using var occupied = await busyLimits.AcquireAsync(CancellationToken.None) ??
        throw new InvalidOperationException("Не удалось занять исходящий слот принимающего шлюза.");
    using var busyKeys = busy.Setup.Keys().Load();
    var busyReplay = busyDatabase.OpenReplayStore(busy.Id);
    var busyLearning = busyDatabase.OpenLearningStore(busy.Id);
    using var busyReceiver = new GatewayPullEndpoint(busy.Setup, trust, busyDatabase, busyReplay,
        upstream, new PullSpool(Path.Combine(busy.Data, "spool"), 8L * MiB), busyLimits, TimeSpan.FromSeconds(180),
        busy.Id, exchangeSettings with { DatabaseFile = Path.Combine(busy.Data, "exchange.sqlite") },
        busyLearning);
    var busyRegular = new GatewayExchangeEndpoint(busy.Setup, trust, busyDatabase, busyReplay, upstream,
        new ExchangeProtocol(new CompactJose(exchangeSettings.MaximumEnvelopeBytes)), busy.Id,
        exchangeSettings.MaximumEnvelopeBytes, exchangeSettings.MaximumLifetimeSeconds, exchangeSettings.AllowedClockSkewSeconds,
        TimeSpan.FromSeconds(exchangeSettings.UpstreamTimeoutSeconds), busyLearning, busyLimits);
    int busyOffers = 0;
    await using var busyHost = Host();
    busyHost.Run(async context =>
    {
        Require(context.Request.Method == "POST" && context.Request.Path == "/blockpost/v1/exchange",
            "Некорректный вызов занятого шлюза.");
        if (context.Request.ContentType == PullExchangeProtocol.OfferMediaType)
            Interlocked.Increment(ref busyOffers);
        var result = context.Request.ContentType == "application/jose"
            ? await busyRegular.Exchange(context, wanKeys) : await busyReceiver.ExchangeAsync(context, wanKeys);
        await result.ExecuteAsync(context);
    });
    await busyHost.StartAsync();
    var busyEndpoint = new Uri(new Uri(busyHost.Urls.Single()), "/blockpost/v1/exchange");
    using (var compact = new GatewayHttpExchange(busyEndpoint, busyKeys.ExportSigningSpki(),
        busyKeys.ExportEncryptionSpki(), ExchangeProtocol.GatewayRole, exchangeSettings.MaximumEnvelopeBytes,
        exchangeSettings.MaximumBodyBytes, TimeSpan.FromSeconds(exchangeSettings.MaximumLifetimeSeconds),
        TimeSpan.FromSeconds(exchangeSettings.UpstreamTimeoutSeconds), allowHttp: true))
    {
        var fixture = fixtures["peer-busy-exhausted"];
        var rejected = await compact.SendAsync(origin, $"/soap?id={fixture.Id}", "POST",
            [new("Content-Type", "text/xml; charset=utf-8"), new("SOAPAction", "\"urn:blockpost:synthetic#Submit\"")],
            await File.ReadAllBytesAsync(fixture.Request.Path), sourceKeys.SigningKey, CancellationToken.None);
        Require(rejected.StatusCode == StatusCodes.Status503ServiceUnavailable && fixture.Dispatches == 0,
            "Компактный вход не вернул проверяемый 503 при занятом исходящем слоте.");
        Console.WriteLine("BLOCKPOST_COMPACT_OUTBOUND_BUSY=PASS active_outbound=1 configured_slots=2 signed_status=503 backend_calls=0");
    }
    var peers = relaySettings with
    {
        Peers = [
            relaySettings.Peers.Single(),
            new("busy", busyEndpoint.AbsoluteUri, Convert.ToBase64String(busyKeys.ExportSigningSpki()),
                Convert.ToBase64String(busyKeys.ExportEncryptionSpki()), AllowHttp: true)
        ],
        Routes = [new("fixture", origin), new("busy", origin)]
    };

    var queueDatabase = BlacklistStore.OpenExternal(Path.Combine(source.Data, "peer-busy-queue.sqlite"), args[1]);
    queueDatabase.OpenReplayStore(source.Id, initialize: true);
    var queueLimits = new TransferLimits(queueDatabase.OpenTransferLimitStore(source.Id), configuredMaximum: 1);
    var delayObserved = new TaskCompletionSource<TimeSpan>(TaskCreationOptions.RunContinuationsAsynchronously);
    var releaseDelay = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    int testExhaustion = 0;
    int exhaustionDelays = 0;
    using var queuedRelay = new LocalRelayEndpoint(peers, exchangeSettings, () => senderSpool, (delay, token) =>
    {
        Require(delay == TimeSpan.FromMinutes(1), "Повтор после ответа занятого шлюза должен ждать минуту.");
        if (Volatile.Read(ref testExhaustion) != 0)
        {
            Interlocked.Increment(ref exhaustionDelays);
            return Task.CompletedTask;
        }
        Require(delayObserved.TrySetResult(delay), "Занятый шлюз получил лишний отложенный повтор.");
        return releaseDelay.Task.WaitAsync(token);
    });
    await using var queuedHost = Host();
    queuedHost.Run(context =>
    {
        context.Connection.RemoteIpAddress = null;
        context.Request.Headers["X-Forwarded-For"] = "127.0.0.1";
        return queuedRelay.SendAsync(context, source.Setup, () => queueLimits);
    });
    await queuedHost.StartAsync();
    using var queueHttp = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
    {
        BaseAddress = new Uri(queuedHost.Urls.Single()),
        Timeout = Timeout.InfiniteTimeSpan
    };
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(15));
    var deferredFixture = fixtures["peer-busy-deferred"];
    var readyFixture = fixtures["peer-busy-ready"];
    using var deferredRequest = CreateRequest(deferredFixture, busyEndpoint.Authority);
    var deferred = queueHttp.SendAsync(deferredRequest, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
    try
    {
        var delay = await delayObserved.Task.WaitAsync(deadline.Token);
        Require(delay == TimeSpan.FromMinutes(1), "Повтор после ответа занятого шлюза должен ждать минуту.");
        while (queueLimits.Read().Active != 0)
            await Task.Delay(10, deadline.Token);
        Require(queueLimits.ReadDeferredCount() == 1 && !deferred.IsCompleted &&
            Volatile.Read(ref busyOffers) == 1 && deferredFixture.Dispatches == 0,
            "Первый отказ занятого шлюза преждевременно завершил или отправил SOAP.");

        using var readyRequest = CreateRequest(readyFixture, endpoint.Authority);
        using var readyReply = await queueHttp.SendAsync(readyRequest, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        await VerifyPeerReplyAsync(readyReply, readyFixture);
        Require(!deferred.IsCompleted && Volatile.Read(ref busyOffers) == 1,
            "Доступный получатель не обошёл отложенный запрос или повтор произошёл слишком рано.");

        occupied.Dispose();
        releaseDelay.SetResult();
        using var deferredReply = await deferred.WaitAsync(deadline.Token);
        await VerifyPeerReplyAsync(deferredReply, deferredFixture);
        Require(Volatile.Read(ref busyOffers) == 2 && queueLimits.ReadDeferredCount() == 0,
            "Ожидалось ровно одно повторное предложение и освобождение места отложенного запроса.");
        Console.WriteLine("PULL_SOAP_PEER_BUSY_QUEUE=PASS delay_seconds=60 active_while_deferred=0 other_peer_completed_first=1 busy_offer_count=2");

        using var alwaysBusy = await busyLimits.AcquireAsync(deadline.Token) ??
            throw new InvalidOperationException("Не удалось снова занять исходящий слот принимающего шлюза.");
        Volatile.Write(ref testExhaustion, 1);
        int offersBeforeExhaustion = Volatile.Read(ref busyOffers);
        var exhaustedFixture = fixtures["peer-busy-exhausted"];
        using var exhaustedRequest = CreateRequest(exhaustedFixture, busyEndpoint.Authority);
        using var exhaustedReply = await queueHttp.SendAsync(exhaustedRequest, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        Require(exhaustedReply.StatusCode == HttpStatusCode.ServiceUnavailable &&
            Volatile.Read(ref busyOffers) - offersBeforeExhaustion == 4 &&
            Volatile.Read(ref exhaustionDelays) == 3 && exhaustedFixture.Dispatches == 0 &&
            queueLimits.ReadDeferredCount() == 0, "Постоянно занятый шлюз получил неверное число повторов.");
        Console.WriteLine("PULL_SOAP_PEER_BUSY_RETRY_LIMIT=PASS offers=4 deferred_attempts=3 backend_calls=0 status=503");
    }
    finally
    {
        occupied.Dispose();
        deadline.Cancel();
        releaseDelay.TrySetResult();
    }

    async Task VerifyPeerReplyAsync(HttpResponseMessage reply, SoapFixture fixture)
    {
        Require(reply.StatusCode == HttpStatusCode.OK && reply.Content.Headers.ContentLength == fixture.Response.Bytes,
            $"{fixture.Id}: получен HTTP {(int)reply.StatusCode} вместо SOAP.");
        await using var body = await reply.Content.ReadAsStreamAsync(deadline.Token);
        string digest = await VerifySoapAsync(body, fixture.Response, fixture.Id, "SubmitResponse", deadline.Token);
        Require(digest == fixture.Response.Sha256 && fixture.BackendRequestSha == fixture.Request.Sha256 &&
            fixture.Dispatches == 1, "SOAP изменился либо вызвал повторную обработку.");
    }
}

async Task CheckQueueAsync()
{
    // Отдельная SQLite не меняет политику двух шлюзов в проверке SOAP.
    var database = BlacklistStore.OpenExternal(Path.Combine(source.Data, "queue-check.sqlite"), args[1]);
    database.OpenReplayStore(source.Id, initialize: true);
    var store = database.OpenTransferLimitStore(source.Id);
    var limits = new TransferLimits(store, TransferLimits.DefaultMaximum);
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
    using var canceled = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
    Require(limits.Read() == (1, 0, 4, 0), "Ожидался один активный слот и четыре места в очереди.");
    using var held = await limits.AcquireAsync(deadline.Token) ??
        throw new InvalidOperationException("Не удалось занять первый слот.");
    Task<TransferLimits.Slot?> first = limits.AcquireAsync(deadline.Token);
    Task<TransferLimits.Slot?> aborted = limits.AcquireAsync(canceled.Token);
    Task<TransferLimits.Slot?> third = limits.AcquireAsync(deadline.Token);
    Task<TransferLimits.Slot?> fourth = limits.AcquireAsync(deadline.Token);
    Require(limits.Read() == (1, 1, 4, 4) && !first.IsCompleted && !aborted.IsCompleted &&
        !third.IsCompleted && !fourth.IsCompleted && limits.TryAcquireInbound() is null &&
        await limits.AcquireAsync(deadline.Token) is null, "Очередь пропустила запрос сверх лимита.");
    canceled.Cancel();
    try
    {
        using var unexpected = await aborted.WaitAsync(deadline.Token);
        throw new InvalidOperationException("Отменённый запрос получил слот.");
    }
    catch (OperationCanceledException error) when (error.CancellationToken == canceled.Token) { }
    Require(limits.Read() == (1, 1, 4, 3), "Отменённый запрос остался в очереди.");
    Task<TransferLimits.Slot?> replacement = limits.AcquireAsync(deadline.Token);
    Require(limits.Read() == (1, 1, 4, 4) && !replacement.IsCompleted, "Место отменённого запроса не освободилось.");
    held.Dispose();

    Task<TransferLimits.Slot?>[] fifo = [first, third, fourth, replacement];
    for (int index = 0; index < fifo.Length; index++)
    {
        using var slot = await fifo[index].WaitAsync(deadline.Token) ??
            throw new InvalidOperationException("Запрос из очереди не получил слот.");
        Require(limits.Read() == (1, 1, 4, fifo.Length - index - 1) &&
            fifo.Skip(index + 1).All(waiter => !waiter.IsCompleted), "Нарушен порядок FIFO или выдан лишний слот.");
    }
    Require(limits.Read() == (1, 0, 4, 0), "После проверки остались занятые слоты.");
    limits.Save(2, 1);
    var reopened = new TransferLimits(store, TransferLimits.DefaultMaximum);
    Require(reopened.Read() == (2, 0, 1, 0), "Сохранённые лимиты не прочитались из SQLite.");
    Console.WriteLine("PULL_SOAP_QUEUE=PASS active=1 queue=4 overflow=rejected cancellation=removed order=fifo persisted=verified");
}

HttpRequestMessage CreateRequest(SoapFixture fixture, string? relayAuthority = null)
{
    var request = new HttpRequestMessage(HttpMethod.Post, $"/relay/{relayAuthority ?? endpoint.Authority}/soap?id={fixture.Id}")
    {
        Content = new StreamContent(File.OpenRead(fixture.Request.Path))
    };
    request.Content.Headers.ContentLength = fixture.Request.Bytes;
    request.Content.Headers.ContentType = MediaTypeHeaderValue.Parse("text/xml; charset=utf-8");
    request.Headers.Add("SOAPAction", "\"urn:blockpost:synthetic#Submit\"");
    return request;
}

async Task CheckGroup(string group, SoapFixture[] cases, Func<CancellationToken, Task>? whileActive = null)
{
    int beforeOffers = offers.Count;
    int beforeFrames = frames.Count;
    var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var pending = cases.Select(async fixture =>
    {
        await start.Task;
        var watch = Stopwatch.StartNew();
        using var request = CreateRequest(fixture);
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        Require(response.StatusCode == HttpStatusCode.OK && response.Content.Headers.ContentLength == fixture.Response.Bytes &&
            response.Content.Headers.ContentType?.MediaType == "text/xml",
            $"{fixture.Id} не получил SOAP-ответ: HTTP {(int)response.StatusCode}.");
        await using var stream = await response.Content.ReadAsStreamAsync();
        string responseSha = await VerifySoapAsync(stream, fixture.Response, fixture.Id, "SubmitResponse", CancellationToken.None);
        Require(fixture.Dispatches == 1 && fixture.BackendRequestSha == fixture.Request.Sha256,
            "Backend получил неверный XML либо был вызван повторно.");
        return new
        {
            id = fixture.Id, requestBytes = fixture.Request.Bytes, replyBytes = fixture.Response.Bytes,
            requestSha256 = fixture.BackendRequestSha, replySha256 = responseSha,
            backendCalls = fixture.Dispatches, elapsedMs = watch.ElapsedMilliseconds
        };
    }).ToArray();
    var wall = Stopwatch.StartNew();
    start.SetResult();
    var allReplies = Task.WhenAll(pending);
    if (whileActive is not null)
    {
        using var observationStop = new CancellationTokenSource();
        Task observation = whileActive(observationStop.Token);
        // Не ждём барьер после окончательного сбоя параллельных запросов.
        if (await Task.WhenAny(allReplies, observation) == allReplies && allReplies.IsFaulted)
            observationStop.Cancel();
        await Task.WhenAll(allReplies, observation);
    }
    var results = await allReplies;
    var seenOffers = offers.ToArray().Skip(beforeOffers).ToArray();
    var seenFrames = frames.ToArray().Skip(beforeFrames).ToArray();
    int expectedFrames = cases.Sum(fixture =>
        1 + (fixture.Request.Bytes > expectedPartSize ? PartCount(fixture.Request.Bytes, expectedPartSize) + 1 : 0) +
        (fixture.Response.Bytes > expectedPartSize ? PartCount(fixture.Response.Bytes, expectedPartSize) : 0));
    Require(seenOffers.Length == cases.Length && seenFrames.Length >= expectedFrames,
        $"{group}: предложений {seenOffers.Length}, кадров {seenFrames.Length}, ожидалось не менее {expectedFrames}.");
    int inlineOffers = seenOffers.Count(bytes => bytes > expectedPartSize);
    int fullRequestParts = seenFrames.Count(frame => frame.Request > expectedPartSize);
    Require(inlineOffers == cases.Count(fixture => fixture.Request.Bytes <= expectedPartSize) &&
        fullRequestParts == cases.Where(fixture => fixture.Request.Bytes > expectedPartSize)
            .Sum(fixture => fixture.Request.Bytes / expectedPartSize), "Не совпала граница inline или число полных частей.");
    Require(seenFrames.All(frame => frame.Request is > 0 and <= PullExchangeProtocol.FrameBytes &&
        frame.Reply is > 0 and <= PullExchangeProtocol.FrameBytes), "Размер защищённого кадра превысил лимит.");
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        group,
        requestTotalBytes = cases.Sum(fixture => fixture.Request.Bytes),
        replyTotalBytes = cases.Sum(fixture => fixture.Response.Bytes),
        offerCount = seenOffers.Length, inlineOffers, fullRequestParts, frameCount = seenFrames.Length,
        maxRequestFrameBytes = seenFrames.Max(frame => frame.Request),
        maxReplyFrameBytes = seenFrames.Max(frame => frame.Reply),
        wallMs = wall.ElapsedMilliseconds,
        results
    }));
}

static int PartCount(long bytes, int partSize) => checked((int)((bytes + partSize - 1) / partSize));

SoapFixture Scenario(string id, long requestBytes, long responseBytes, int seed) =>
    new(id, MakeSoapFile(id, "Submit", requestBytes, seed), MakeSoapFile(id, "SubmitResponse", responseBytes, seed + 1));

SoapBody MakeSoapFile(string id, string operation, long size, int seed)
{
    string path = Path.Combine(scratch, $"{id}.{operation}.xml");
    using var file = File.Create(path);
    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    byte[] header = Encoding.UTF8.GetBytes($"""<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="{soapNamespace}" xmlns:f="{fixtureNamespace}"><s:Body><f:{operation} id="{id}">""");
    byte[] footer = Encoding.UTF8.GetBytes($"</f:{operation}></s:Body></s:Envelope>");
    var raw = new byte[48 * KiB];
    var encoded = new byte[64 * KiB];
    var random = new Random(seed);
    Write(header);
    long remaining = size - header.Length - footer.Length;
    while (remaining > 0)
    {
        random.NextBytes(raw);
        Base64.EncodeToUtf8(raw, encoded, out _, out int written);
        int count = (int)Math.Min(remaining, written);
        Write(encoded.AsSpan(0, count));
        remaining -= count;
    }
    Write(footer);
    Require(file.Length == size, "Синтетический SOAP имеет неверный размер.");
    return new(path, size, Convert.ToHexStringLower(hash.GetHashAndReset()));

    void Write(ReadOnlySpan<byte> bytes)
    {
        file.Write(bytes);
        hash.AppendData(bytes);
    }
}

async Task<string> VerifySoapAsync(Stream input, SoapBody expected, string id, string operation, CancellationToken cancellation)
{
    var fileName = Path.Combine(scratch, Guid.NewGuid().ToString("N") + ".receive");
    await using var copy = new FileStream(fileName, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 64 * KiB,
        FileOptions.Asynchronous | FileOptions.DeleteOnClose);
    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    long total = 0;
    byte[] buffer = new byte[64 * KiB];
    while (true)
    {
        int received = await input.ReadAsync(buffer, cancellation);
        if (received == 0)
            break;
        total += received;
        Require(total <= expected.Bytes, "SOAP-объект превышает ожидаемый размер.");
        hash.AppendData(buffer.AsSpan(0, received));
        await copy.WriteAsync(buffer.AsMemory(0, received), cancellation);
    }
    string digest = Convert.ToHexStringLower(hash.GetHashAndReset());
    Require(total == expected.Bytes && digest == expected.Sha256, "Размер или SHA-256 SOAP не совпал.");
    copy.Position = 0;
    using var xml = XmlReader.Create(copy, new XmlReaderSettings
    {
        DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = expected.Bytes
    });
    int elements = 0;
    var text = new char[32 * KiB];
    while (xml.Read())
    {
        if (xml.NodeType == XmlNodeType.Text)
        {
            while (xml.ReadValueChunk(text, 0, text.Length) != 0) { }
            continue;
        }
        if (xml.NodeType != XmlNodeType.Element)
            continue;
        elements++;
        Require(elements switch
        {
            1 => xml is { Depth: 0, LocalName: "Envelope" } && xml.NamespaceURI == soapNamespace,
            2 => xml is { Depth: 1, LocalName: "Body" } && xml.NamespaceURI == soapNamespace,
            3 => xml.Depth == 2 && xml.LocalName == operation && xml.NamespaceURI == fixtureNamespace && xml.GetAttribute("id") == id,
            _ => false
        }, "Неожиданная структура SOAP.");
    }
    Require(elements == 3, "Не найден SOAP Envelope/Body и тестовый метод.");
    return digest;
}

(ServerSetup Setup, string Data, Guid Id) MakeInstallation(string name)
{
    string dir = Directory.CreateDirectory(Path.Combine(scratch, name)).FullName;
    string card = Directory.CreateDirectory(Path.Combine(dir, "card")).FullName;
    string data = Directory.CreateDirectory(Path.Combine(dir, "data")).FullName;
    string journal = Directory.CreateDirectory(Path.Combine(dir, "journal")).FullName;
    string secrets = Directory.CreateDirectory(Path.Combine(dir, "secrets")).FullName;
    string key = Path.Combine(secrets, "admin.key");
    var setup = new ServerSetup(card, data, key, journal);
    Guid id = setup.Gate.PrepareNew();
    Directory.CreateDirectory(Path.Combine(data, "administrators"));
    AdminCredentialStore.CreateEncryptionKey(key);
    setup.Accounts(id).Create("soap-fixture", Convert.ToHexString(RandomNumberGenerator.GetBytes(24)));
    setup.Settings().Save(new NodeSettings(name, "127.0.0.1", "UTC"));
    using (setup.Keys().CreateOrLoad()) { }
    setup.Gate.CompleteSetup(setup.ValidateReadyState);
    return (setup, data, id);
}

BlacklistStore MakeExchangeDatabase((ServerSetup Setup, string Data, Guid Id) installation)
{
    var db = BlacklistStore.OpenExternal(Path.Combine(installation.Data, "exchange.sqlite"), args[1]);
    db.OpenReplayStore(installation.Id, initialize: true);
    return db;
}

static WebApplication Host()
{
    var builder = WebApplication.CreateSlimBuilder();
    builder.Logging.ClearProviders();
    builder.WebHost.ConfigureKestrel(options =>
    {
        options.Limits.MaxRequestBodySize = null;
        options.Listen(IPAddress.Loopback, 0, listener => listener.Protocols = HttpProtocols.Http1);
    });
    return builder.Build();
}

static void Require(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}

sealed record SoapBody(string Path, long Bytes, string Sha256);
sealed record SoapFixture(string Id, SoapBody Request, SoapBody Response)
{
    public bool IsParallel => Id.StartsWith("parallel-", StringComparison.Ordinal);
    public int Dispatches;
    public string? BackendRequestSha;
}
