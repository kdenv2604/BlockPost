using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using BlockPost.Exchange;

const int ReadSize = 4096;
const int ReadDelayMs = 300;
const int Maximum = PullExchangeProtocol.RequiredEnvelopeBytes;
var control = PullExchangeProtocol.CreateControlProtocol(Maximum);
using var sender = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var senderPublic = CompactJose.ImportSignatureKey(sender.ExportSubjectPublicKeyInfo());
using var peer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
using var encryption = RSA.Create(3072);
string senderId = CompactJose.GetKeyId(senderPublic.ExportSubjectPublicKeyInfo());
byte[] peerSpki = peer.ExportSubjectPublicKeyInfo();
byte[] encryptionSpki = encryption.ExportSubjectPublicKeyInfo();
string peerId = CompactJose.GetKeyId(peerSpki);
string encryptionId = CompactJose.GetKeyId(encryptionSpki);
byte[] secret = RandomNumberGenerator.GetBytes(32);
byte[] replyBody = [42];
var reply = new PullReply(200, [], new(ExchangeProtocol.CreateRequestId(), replyBody.Length,
    Convert.ToHexStringLower(SHA256.HashData(replyBody))));
int storeAttempts = 0;
int slicesAccepted = 0;
long bytesRead = 0;
long committed = 0;
int dispatches = 0;
string? transferId = null;
int acceptedOffset = 0;
byte[] request = RandomNumberGenerator.GetBytes(PullSpool.PartBytes + 1);
string[] partDigests =
[
    Convert.ToHexStringLower(SHA256.HashData(request.AsSpan(0, PullSpool.PartBytes))),
    Convert.ToHexStringLower(SHA256.HashData(request.AsSpan(PullSpool.PartBytes)))
];

var builder = WebApplication.CreateSlimBuilder();
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(server => server.Listen(IPAddress.Loopback, 0));
await using var app = builder.Build();
app.MapPost("/blockpost/v1/exchange", async context =>
{
    CancellationToken token = context.RequestAborted;
    using var input = new MemoryStream();
    string? mediaType = context.Request.ContentType;
    if (mediaType == PullExchangeProtocol.OfferMediaType)
    {
        await context.Request.Body.CopyToAsync(input, token);
        string jws = Encoding.ASCII.GetString(input.ToArray());
        var offer = control.VerifyRequest(jws, senderPublic, senderId, encryptionId,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds(), 180, 1);
        var content = control.OpenRequest(offer, encryption);
        var manifest = PullExchangeProtocol.Unpack<PullManifest>(content.Body, out var inline);
        if (inline.Length != 0 || manifest.PartCount != 2)
            throw new InvalidOperationException("Ожидался манифест двух частей.");
        transferId = manifest.Id;
        byte[] start = PullExchangeProtocol.Pack(new PullStart(secret, 0));
        string response = control.SealReply(new(200, [], start), offer.RequestId, jws,
            content.ReplyKey, peer, peerId);
        context.Response.ContentType = mediaType;
        await context.Response.WriteAsync(response, token);
        return;
    }

    if (mediaType != PullExchangeProtocol.FrameMediaType)
        throw new InvalidOperationException("Неожиданный формат сообщения.");
    // Задержка чтения для кадров с данными моделирует медленный путь.
    // Управляющие сообщения и ответы свободно проходят в ту же сессию.
    if (context.Request.ContentLength > 512)
    {
        if (context.Request.ContentLength > PullSpool.PartBytes)
            Interlocked.Increment(ref storeAttempts);
        byte[] buffer = new byte[ReadSize];
        while (true)
        {
            int count = await context.Request.Body.ReadAsync(buffer, token);
            if (count == 0)
                break;
            Interlocked.Add(ref bytesRead, count);
            input.Write(buffer, 0, count);
            await Task.Delay(ReadDelayMs, token);
        }
    }
    else
    {
        await context.Request.Body.CopyToAsync(input, token);
    }

    byte[] frame = input.ToArray();
    string id = PullExchangeProtocol.ReadTransferId(frame);
    if (id != transferId)
        throw new InvalidOperationException("Кадр чужой передачи.");
    byte[] plaintext = PullExchangeProtocol.OpenFrame(id, secret, frame);
    var command = PullExchangeProtocol.Unpack<ObservedCommand>(plaintext, out var bytes);
    var progress = command.Operation switch
    {
        PullExchangeProtocol.PartStatus => new ObservedProgress(Interlocked.Read(ref committed)),
        PullExchangeProtocol.StorePart => Store(command.Part, bytes),
        "store-slice" => StoreSlice(command, bytes),
        PullExchangeProtocol.Status => CompleteUpload(),
        PullExchangeProtocol.Complete => new ObservedProgress(Interlocked.Read(ref committed)),
        _ => throw new InvalidOperationException("Неожиданная команда.")
    };
    byte[] packed = PullExchangeProtocol.Pack(progress, progress.Reply is null ? [] : replyBody);
    context.Response.ContentType = mediaType;
    await context.Response.Body.WriteAsync(
        PullExchangeProtocol.SealFrame(id, secret, packed, PullExchangeProtocol.ReadNonce(frame)), token);
});
await app.StartAsync();

var endpoint = new Uri(new Uri(app.Urls.Single()), "/blockpost/v1/exchange");
var spool = new PullSpool(Path.Combine(args.Single(), "weak-link-spool"));
using var gateway = new PullHttpExchange(endpoint, peerSpki, encryptionSpki, ExchangeProtocol.GatewayRole,
    Maximum, TimeSpan.FromSeconds(180), TimeSpan.FromSeconds(3), allowHttp: true);
using var inputBody = new MemoryStream(request, writable: false);
using var result = await gateway.SendAsync(new("https://target.invalid", "/soap", "POST", []),
    inputBody, request.Length, spool, sender, CancellationToken.None);
using var body = result.OpenRead();
using var output = new StreamReader(body);
string message = await output.ReadToEndAsync();
Console.WriteLine(JsonSerializer.Serialize(new
{
    result.StatusCode, result.Verified, fullFrameBytes = PullSpool.PartBytes, storeAttempts,
    bytesRead, committed, dispatches, slicesAccepted, rateBytesPerSecond = ReadSize * 1000 / ReadDelayMs
}));
if (result is { StatusCode: 200, Verified: true } && committed == 2 && dispatches == 1 && message == "*" && slicesAccepted > 1)
{
    Console.WriteLine("SLOW_FRAME_DELIVERED=PASS");
    return 0;
}
if (result.StatusCode == 502 && storeAttempts >= 2 && bytesRead > 0 && committed == 0 && dispatches == 0 &&
    message == "Результат запроса неизвестен.")
    Console.WriteLine("SLOW_FRAME_PROGRESS_CANCELLED=REPRODUCED");
else
    Console.WriteLine("SLOW_FRAME_UNEXPECTED_RESULT");
return 1;

ObservedProgress Store(long part, byte[] bytes)
{
    if (part != Interlocked.Read(ref committed) ||
        bytes.Length != (part == 0 ? PullSpool.PartBytes : 1) ||
        !request.AsSpan((int)part * PullSpool.PartBytes, bytes.Length).SequenceEqual(bytes))
        throw new InvalidOperationException("Получены неверные данные части.");
    return new ObservedProgress(Interlocked.Increment(ref committed));
}

ObservedProgress StoreSlice(ObservedCommand command, byte[] bytes)
{
    long part = command.Part;
    int partLength = part == 0 ? PullSpool.PartBytes : 1;
    if (part != Interlocked.Read(ref committed) || command.Offset != acceptedOffset || bytes.Length == 0 ||
        bytes.Length > partLength - acceptedOffset || command.PartSha256 != partDigests[part] ||
        !request.AsSpan((int)part * PullSpool.PartBytes + acceptedOffset, bytes.Length).SequenceEqual(bytes))
        throw new InvalidOperationException("Получен неверный фрагмент части.");
    acceptedOffset += bytes.Length;
    Interlocked.Increment(ref slicesAccepted);
    if (acceptedOffset < partLength)
        return new ObservedProgress(part, NextOffset: acceptedOffset);
    acceptedOffset = 0;
    return new ObservedProgress(Interlocked.Increment(ref committed), NextOffset: partLength);
}

ObservedProgress CompleteUpload()
{
    if (Interlocked.Read(ref committed) != 2 || Interlocked.Increment(ref dispatches) != 1)
        throw new InvalidOperationException("Запрос дошёл до приложения до полной передачи или дважды.");
    return new ObservedProgress(2, reply);
}

// Эти формы позволяют одним тестом проверить прежний и новый код без
// зависимости от наличия полей фрагментации в тестируемой сборке.
sealed record ObservedCommand(string Operation, long Part = -1, string? PartSha256 = null,
    int? Offset = null, int? SliceLength = null);
sealed record ObservedProgress(long NextPart, PullReply? Reply = null, int Error = 0,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? NextOffset = null);
