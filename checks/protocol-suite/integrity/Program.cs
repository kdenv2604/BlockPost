using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using BlockPost.Exchange;

const string intercept = "Integrity check failed — possible interception.";
const string origin = "https://target.invalid";
int maximum = PullExchangeProtocol.RequiredEnvelopeBytes;
var protocol = PullExchangeProtocol.CreateControlProtocol(maximum);
var noticeJose = new CompactJose(PullExchangeProtocol.MaximumIntegrityNoticeBytes);
using var sender = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var peer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var untrusted = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var encryption = RSA.Create(3072);
byte[] senderSpki = sender.ExportSubjectPublicKeyInfo();
string senderId = CompactJose.GetKeyId(senderSpki);
string peerId = CompactJose.GetKeyId(peer.ExportSubjectPublicKeyInfo());
byte[] encryptionSpki = encryption.ExportSubjectPublicKeyInfo();
string encryptionId = CompactJose.GetKeyId(encryptionSpki);
byte[] replyBody = [11, 12, 13];
var replyManifest = new PullManifest(ExchangeProtocol.CreateRequestId(), replyBody.Length,
    Convert.ToHexStringLower(SHA256.HashData(replyBody)));
var replyMetadata = new PullReply(200, [], replyManifest);
byte[] body = RandomNumberGenerator.GetBytes(PullSpool.PartBytes + 1);
string spoolPath = Directory.CreateDirectory(Path.Combine(args.Single(), Guid.NewGuid().ToString("N"))).FullName;
var spool = new PullSpool(spoolPath);
using (var captured = await spool.CaptureAsync(new MemoryStream(body), body.Length, CancellationToken.None))
    Console.WriteLine($"SPOOL_READY={captured.Manifest.Length}");

Scenario[] cases =
[
    new("valid", 200, true, null, ["part", "part", "status", "complete"]),
    new("legacy-rejection", 403, false, "Шлюз BlockPost отклонил передачу.", []),
    new("wrong-signer", 502, false, intercept, []),
    new("changed-part-ack", 502, false, intercept, ["part", "abort-integrity"]),
    new("replayed-part-ack", 502, false, intercept, ["part", "part", "abort-integrity"]),
    new("changed-final-ack", 502, false, intercept, ["part", "part", "status", "complete", "abort-integrity"]),
    new("changed-udp-part-ack", 502, false, intercept, ["part", "abort-integrity"], expectedUdpFrames: 1),
    new("reported-offer", 502, false, intercept, []),
    new("reported-status", 502, false, intercept, ["part", "part", "status"])
];
var byTarget = cases.ToDictionary(item => item.Target, StringComparer.Ordinal);
var byTransfer = new ConcurrentDictionary<string, Scenario>(StringComparer.Ordinal);
var offerIds = new ConcurrentDictionary<string, byte>(StringComparer.Ordinal);
var nonces = new ConcurrentDictionary<string, byte>(StringComparer.Ordinal);
int httpDispatches = 0;
int udpDispatches = 0;
await using var udp = new PullUdpServer(new IPEndPoint(IPAddress.Loopback, 0),
    id => byTransfer.TryGetValue(id, out var item) ? item.Secret.ToArray() : null,
    (frame, _, _) =>
    {
        Interlocked.Increment(ref udpDispatches);
        return ProcessFrame(frame, null);
    });

using var tlsKey = RSA.Create(2048);
using var untrustedCertificate = CreateLoopbackCertificate(tlsKey);
var builder = WebApplication.CreateSlimBuilder();
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.WebHost.ConfigureKestrel(options =>
{
    options.Listen(IPAddress.Loopback, 0);
    options.Listen(IPAddress.Loopback, 0, listener => listener.UseHttps(untrustedCertificate));
});
await using var app = builder.Build();
app.MapPost("/blockpost/v1/exchange", async context =>
{
    Interlocked.Increment(ref httpDispatches);
    using var stream = new MemoryStream();
    await context.Request.Body.CopyToAsync(stream, context.RequestAborted);
    byte[] data = stream.ToArray();
    byte[]? response;
    if (context.Request.ContentType == PullExchangeProtocol.OfferMediaType)
    {
        string jws = Encoding.ASCII.GetString(data);
        using var senderPublic = CompactJose.ImportSignatureKey(senderSpki);
        var request = protocol.VerifyRequest(jws, senderPublic, senderId, encryptionId,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds(), 180, 1);
        var content = protocol.OpenRequest(request, encryption);
        var manifest = PullExchangeProtocol.Unpack<PullManifest>(content.Body, out var inline);
        Scenario item = byTarget[content.Target];
        Interlocked.Increment(ref item.Offers);
        if (inline.Length != 0 || manifest.Length != body.Length || manifest.Id == request.RequestId ||
            !offerIds.TryAdd(request.RequestId, 0) || !byTransfer.TryAdd(manifest.Id, item))
            throw new InvalidOperationException($"{item.Name}: offer was duplicated or used the wrong manifest.");

        PullStart start = item.Name switch
        {
            "legacy-rejection" => new([], 0, Error: 403),
            "reported-offer" => new([], 0, Error: 400)
            {
                IntegrityNotice = SignPeerReport(manifest.Id)
            },
            _ => new(item.Secret, 0)
            {
                UdpPort = item.ExpectedUdpFrames == 0 ? null : udp.LocalEndpoint.Port
            }
        };
        byte[] packed = PullExchangeProtocol.Pack(start);
        response = Encoding.ASCII.GetBytes(protocol.SealReply(new(200, [], packed), request.RequestId, jws,
            content.ReplyKey, item.Name == "wrong-signer" ? untrusted : peer, peerId));
    }
    else
    {
        if (context.Request.ContentType != PullExchangeProtocol.FrameMediaType)
            throw new InvalidOperationException("Unexpected frame content type.");
        response = await ProcessFrame(data, context);
    }

    if (response is not null)
    {
        context.Response.ContentType = context.Request.ContentType;
        await context.Response.Body.WriteAsync(response, context.RequestAborted);
    }
});
await app.StartAsync();
var addresses = app.Urls.Select(address => new Uri(address)).ToArray();
var endpoint = new Uri(addresses.Single(address => address.Scheme == Uri.UriSchemeHttp), "/blockpost/v1/exchange");
var untrustedEndpoint = new Uri(addresses.Single(address => address.Scheme == Uri.UriSchemeHttps), "/blockpost/v1/exchange");
using var exchange = new PullHttpExchange(endpoint, peer.ExportSubjectPublicKeyInfo(), encryptionSpki,
    ExchangeProtocol.GatewayRole, maximum, TimeSpan.FromSeconds(180), TimeSpan.FromSeconds(3), allowHttp: true,
    openDatagram: (host, port, id, key) => new PullUdpClient(host, port, id, key));

await CheckUntrustedTls();
foreach (Scenario item in cases)
    await Check(item);

// Allow a retry of the deliberately rejected abort response to show up.
await Task.Delay(TimeSpan.FromSeconds(3));
foreach (Scenario item in cases)
    CheckFrameTrace(item);
Console.WriteLine("BLOCKPOST_INTEGRITY_CHECK=PASS");

string SignPeerReport(string id) =>
    PullExchangeProtocol.SignIntegrityNotice(id, PullExchangeProtocol.RequestIntegrityFailed, peer, senderId);

async Task CheckUntrustedTls()
{
    using var tlsExchange = new PullHttpExchange(untrustedEndpoint, peer.ExportSubjectPublicKeyInfo(), encryptionSpki,
        ExchangeProtocol.GatewayRole, maximum, TimeSpan.FromSeconds(180), TimeSpan.FromSeconds(3),
        openDatagram: (host, port, id, key) => new PullUdpClient(host, port, id, key));
    using var requestBody = new MemoryStream(body, writable: false);
    using var result = await tlsExchange.SendAsync(new(origin, "/soap/untrusted-tls", "POST", []),
        requestBody, body.Length, spool, sender, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10));
    using var reply = result.OpenRead();
    using var reader = new StreamReader(reply);
    string text = await reader.ReadToEndAsync();
    if (result.StatusCode != 502 || result.Verified || text != "TLS connection could not be verified." ||
        Volatile.Read(ref httpDispatches) != 0 || Volatile.Read(ref udpDispatches) != 0)
        throw new InvalidOperationException($"untrusted-tls: status={result.StatusCode}, verified={result.Verified}, " +
            $"HTTP dispatches={httpDispatches}, UDP dispatches={udpDispatches}, body={text}.");
    Console.WriteLine("untrusted-tls: HTTP 502, no HTTP/UDP dispatch or integrity notice");
}

async Task<byte[]?> ProcessFrame(byte[] frame, HttpContext? http)
{
    string id = PullExchangeProtocol.ReadTransferId(frame);
    Scenario item = byTransfer[id];
    string nonce = Convert.ToHexStringLower(PullExchangeProtocol.ReadNonce(frame));
    if (!nonces.TryAdd(nonce, 0))
        throw new InvalidOperationException($"{item.Name}: command nonce was repeated.");

    byte[] plain = PullExchangeProtocol.OpenFrame(id, item.Secret, frame);
    var command = PullExchangeProtocol.Unpack<PullCommand>(plain, out var payload);
    item.Frames.Enqueue(new(command.Operation, command.Part, http is not null));
    if (command.Operation == PullExchangeProtocol.AbortIntegrity)
    {
        if (http is null || command.Part != -1 || command.PartSha256 is not null ||
            frame.Length > PullExchangeProtocol.MaximumIntegrityNoticeBytes || !Ascii.IsValid(payload))
            throw new InvalidOperationException($"{item.Name}: unexpected abort transport or wire shape.");

        string signedNotice = Encoding.ASCII.GetString(payload);
        using var senderPublic = CompactJose.ImportSignatureKey(senderSpki);
        PullExchangeProtocol.VerifyIntegrityNotice(signedNotice, id,
            PullExchangeProtocol.ResponseIntegrityFailed, senderPublic, peerId);
        using var notice = JsonDocument.Parse(noticeJose.Verify(signedNotice, senderPublic, senderId));
        string[] fields = notice.RootElement.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal).ToArray();
        if (!fields.SequenceEqual(["kind", "profile", "recipientKeyId", "transferId"]) ||
            Encoding.ASCII.GetString(frame).Contains(signedNotice, StringComparison.Ordinal))
            throw new InvalidOperationException($"{item.Name}: abort carried application data or exposed the signed notice.");

        http.Response.OnCompleted(() =>
        {
            item.AbortResponseCompleted.TrySetResult();
            return Task.CompletedTask;
        });
        item.AbortReceived.TrySetResult(frame.Length);
        await item.ReleaseAbortResponse.Task.WaitAsync(http.RequestAborted);
        if (item.Name == "changed-udp-part-ack")
        {
            http.Response.StatusCode = 503;
            return null;
        }
        return SealReply(new PullProgress(0), []);
    }

    PullProgress progress = command.Operation switch
    {
        PullExchangeProtocol.StorePart => new(command.Part + 1),
        PullExchangeProtocol.Status when item.Name == "reported-status" => new(2, Error: 400)
        {
            IntegrityNotice = SignPeerReport(id)
        },
        PullExchangeProtocol.Status => new(2, replyMetadata),
        PullExchangeProtocol.Complete => new(2),
        _ => throw new InvalidOperationException($"{item.Name}: unexpected operation {command.Operation}.")
    };
    byte[] response = SealReply(progress, progress.Reply is null ? [] : replyBody);
    if (item.Name == "replayed-part-ack" && command.Operation == PullExchangeProtocol.StorePart)
    {
        if (command.Part == 0)
            item.FirstPartAck = response;
        else
            // The old reply is authentic for part zero, but bound to that request's nonce.
            return item.FirstPartAck ?? throw new InvalidOperationException("Part zero acknowledgment was not recorded.");
    }
    if (((item.Name is "changed-part-ack" or "changed-udp-part-ack") && command.Operation == PullExchangeProtocol.StorePart) ||
        (item.Name == "changed-final-ack" && command.Operation == PullExchangeProtocol.Complete))
        response[^1] ^= 1;
    return response;

    byte[] SealReply(PullProgress metadata, byte[] bytes) =>
        PullExchangeProtocol.SealFrame(id, item.Secret, PullExchangeProtocol.Pack(metadata, bytes),
            PullExchangeProtocol.ReadNonce(frame));
}

async Task Check(Scenario item)
{
    using var requestBody = new MemoryStream(body, writable: false);
    Task<PullExchangeResult> send = exchange.SendAsync(new(origin, item.Target, "POST", []),
        requestBody, body.Length, spool, sender, CancellationToken.None);
    int abortBytes = 0;
    try
    {
        if (item.ExpectAbort)
        {
            // При 30 датаграммах/с отправка части в 256 КиБ занимает около восьми секунд.
            var observationTime = TimeSpan.FromSeconds(item.ExpectedUdpFrames == 0 ? 5 : 15);
            abortBytes = await item.AbortReceived.Task.WaitAsync(observationTime);
        }
        using var result = await send.WaitAsync(item.ExpectAbort ? TimeSpan.FromSeconds(1) : TimeSpan.FromSeconds(10));
        if (item.ExpectAbort && item.AbortResponseCompleted.Task.IsCompleted)
            throw new InvalidOperationException($"{item.Name}: the result did not precede the held abort response.");

        using var input = result.OpenRead();
        using var received = new MemoryStream();
        await input.CopyToAsync(received);
        byte[] response = received.ToArray();
        if (result.StatusCode != item.ExpectedStatus || result.Verified != item.ExpectedVerified ||
            (item.ExpectedVerified ? !response.SequenceEqual(replyBody) : Encoding.UTF8.GetString(response) != item.ExpectedText))
            throw new InvalidOperationException($"{item.Name}: status={result.StatusCode}, verified={result.Verified}, body={Encoding.UTF8.GetString(response)}.");

        CheckFrameTrace(item);
        Console.WriteLine($"{item.Name}: HTTP {result.StatusCode}, verified={result.Verified}, " +
            $"UDP={item.ExpectedUdpFrames}, abortBytes={abortBytes}, resultBeforeAbortResponse={item.ExpectAbort}");
    }
    finally
    {
        item.ReleaseAbortResponse.TrySetResult();
    }

    if (item.ExpectAbort)
        await item.AbortResponseCompleted.Task.WaitAsync(TimeSpan.FromSeconds(5));
}

static X509Certificate2 CreateLoopbackCertificate(RSA key)
{
    var request = new CertificateRequest("CN=BlockPost loopback test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    var names = new SubjectAlternativeNameBuilder();
    names.AddIpAddress(IPAddress.Loopback);
    request.CertificateExtensions.Add(names.Build());
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(
        X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true));
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
        new OidCollection { new("1.3.6.1.5.5.7.3.1") }, critical: false));
    var now = DateTimeOffset.UtcNow;
    return request.CreateSelfSigned(now.AddMinutes(-1), now.AddMinutes(20));
}

static void CheckFrameTrace(Scenario item)
{
    ObservedFrame[] frames = item.Frames.ToArray();
    long[] expectedParts = item.ExpectedCommands.Count(operation => operation == PullExchangeProtocol.StorePart) switch
    {
        0 => [],
        1 => [0],
        _ => [0, 1]
    };
    if (item.Offers != 1 || frames.Count(frame => !frame.Http) != item.ExpectedUdpFrames ||
        !frames.Select(frame => frame.Operation).SequenceEqual(item.ExpectedCommands) ||
        !frames.Where(frame => frame.Operation == PullExchangeProtocol.StorePart).Select(frame => frame.Part).SequenceEqual(expectedParts) ||
        frames.Any(frame => frame.Operation == PullExchangeProtocol.AbortIntegrity && !frame.Http))
        throw new InvalidOperationException($"{item.Name}: offers={item.Offers}, " +
            $"frames={string.Join(',', frames.Select(frame => $"{frame.Operation}:{frame.Part}:{(frame.Http ? "HTTP" : "KCP")}"))}.");
}

sealed record ObservedFrame(string Operation, long Part, bool Http);

sealed class Scenario(string name, int expectedStatus, bool expectedVerified, string? expectedText,
    string[] expectedCommands, int expectedUdpFrames = 0)
{
    public string Name { get; } = name;
    public string Target { get; } = "/soap/" + name;
    public int ExpectedStatus { get; } = expectedStatus;
    public bool ExpectedVerified { get; } = expectedVerified;
    public string? ExpectedText { get; } = expectedText;
    public string[] ExpectedCommands { get; } = expectedCommands;
    public int ExpectedUdpFrames { get; } = expectedUdpFrames;
    public bool ExpectAbort => ExpectedCommands.Contains(PullExchangeProtocol.AbortIntegrity);
    public byte[] Secret { get; } = RandomNumberGenerator.GetBytes(32);
    public ConcurrentQueue<ObservedFrame> Frames { get; } = new();
    public TaskCompletionSource<int> AbortReceived { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource ReleaseAbortResponse { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public TaskCompletionSource AbortResponseCompleted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public byte[]? FirstPartAck { get; set; }
    public int Offers;
}
