using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using BlockPost.Exchange;

if (args is ["--lost-response"])
{
    await CheckLostResponseAsync();
    return;
}
if (args is ["--partial-response"])
{
    await CheckPartialResponseAsync();
    return;
}
if (args is ["--idle-progress"])
{
    await CheckIdleProgressAsync();
    return;
}
if (args is ["--upload-window"])
{
    await CheckUploadWindowAsync();
    return;
}
if (args is ["--paced-retransmission"])
{
    CheckPacedRetransmission();
    return;
}

const int forwardPacketsPerSecond = 28;
var delays = new[] { 2, 4, 6, 8 };
var transfer = ExchangeProtocol.CreateRequestId();
byte[] secret = RandomNumberGenerator.GetBytes(32);
var body = new byte[PullSpool.PartBytes];
new Random(20261112).NextBytes(body);
byte[][] payloads = [body, [1, 2, 3], [4, 5], [6, 7]];
byte[][] frames = payloads.Select((payload, index) => MakeFrame(index, payload)).ToArray();
byte[] firstFrame = frames[0];
byte[] nextFrame = frames[1];
var releaseAbandoned = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
int dispatches = 0;
try
{
    await using var receiver = new PullUdpServer(
        new IPEndPoint(IPAddress.Loopback, 0),
        id => id == transfer ? secret.ToArray() : null,
        async (frame, _, token) =>
        {
            token.ThrowIfCancellationRequested();
            int index = Interlocked.Increment(ref dispatches) - 1;
            Require(index < frames.Length && frame.AsSpan().SequenceEqual(frames[index]),
                "The receiver got unexpected sealed-frame bytes or dispatched the same command twice.");
            byte[] request = PullExchangeProtocol.OpenFrame(transfer, secret, frame);
            try
            {
                var command = PullExchangeProtocol.Unpack<PullCommand>(request, out byte[] payload);
                Require(command.Part == index && command.Operation == PullExchangeProtocol.StorePart,
                    "Unexpected next command.");
                Require(payload.AsSpan().SequenceEqual(payloads[index]), "Unexpected decrypted test payload.");
                if (index == 2)
                    await releaseAbandoned.Task.WaitAsync(token);
                byte[] reply = PullExchangeProtocol.Pack(new PullProgress(index + 1));
                return PullExchangeProtocol.SealFrame(transfer, secret, reply, PullExchangeProtocol.ReadNonce(frame));
            }
            finally { CryptographicOperations.ZeroMemory(request); }
        });
    await using var link = new Link(receiver.LocalEndpoint, forwardPacketsPerSecond);
    await using var client = new PullUdpClient("127.0.0.1", link.Port, transfer, secret);
    var firstStart = Stopwatch.StartNew();
    try
    {
        _ = await Exchange(firstFrame);
        throw new InvalidOperationException("First attempt unexpectedly completed inside three seconds.");
    }
    catch (OperationCanceledException)
    {
        Require(link.Hellos > 0 && link.ForwardedData > 0 && dispatches == 0 && link.EpochCount == 1,
            "First timeout must occur during a live, partially received KCP request.");
        Console.WriteLine($"FIRST_TIMEOUT elapsed_ms={firstStart.ElapsedMilliseconds} forwarded_data={link.ForwardedData} epochs={link.EpochCount}");
    }

    byte[]? resumed = null;
    foreach (int delay in delays)
    {
        await Task.Delay(TimeSpan.FromSeconds(delay));
        try { resumed = await Exchange(firstFrame); }
        catch (OperationCanceledException)
        {
            Console.WriteLine($"RETRY_TIMEOUT wait_s={delay} epochs={link.EpochCount}");
        }
        Require(link.EpochCount == 1 && link.ClientSocketCount == 1,
            $"An identical sealed frame restarted the UDP path: epochs={link.EpochCount} sockets={link.ClientSocketCount}.");
        if (resumed is not null)
        {
            Console.WriteLine($"RETRY_RESUMED wait_s={delay} epochs={link.EpochCount} sockets={link.ClientSocketCount}");
            break;
        }
    }
    Require(resumed is not null && ReadReply(resumed, firstFrame) == 1 && dispatches == 1,
        "The resumed frame did not obtain its own authenticated response exactly once.");

    link.ArmStaleReplay();
    byte[] next = await Exchange(nextFrame);
    Require(ReadReply(next, nextFrame) == 2 && dispatches == 2 && link.StaleReplayCount == 1 &&
        link.EpochCount == 1 && link.ClientSocketCount == 1,
        "The distinct frame consumed a stale response or restarted the UDP path.");
    Console.WriteLine($"KCP_RESUME PASS epochs={link.EpochCount} sockets={link.ClientSocketCount} dispatches={dispatches} stale_replays={link.StaleReplayCount} rate_pps={forwardPacketsPerSecond}");

    // Model an HTTP fallback completing a command while its previous UDP
    // response is still pending. Deliver that authentic but stale response
    // to the new socket deliberately.
    try
    {
        _ = await Exchange(frames[2]);
        throw new InvalidOperationException("The deliberately delayed reply should have timed out.");
    }
    catch (OperationCanceledException)
    {
        Require(dispatches == 3 && link.EpochCount == 1 && link.UniqueResponseCount == 2,
            "The abandoned UDP command did not have an in-flight response on the original epoch.");
    }
    releaseAbandoned.SetResult();
    await link.WaitForResponseAsync(3);
    link.ArmStaleReplay();
    byte[] afterFallback = await Exchange(frames[3]);
    Require(ReadReply(afterFallback, frames[3]) == 4 && dispatches == 4 && link.StaleReplayCount == 2 &&
        link.EpochCount == 2,
        "A new frame after an abandoned UDP attempt failed to use a fresh epoch.");
    Console.WriteLine($"KCP_ABANDONED PASS epochs={link.EpochCount} dispatches={dispatches} stale_replays={link.StaleReplayCount}");

    async Task<byte[]> Exchange(byte[] frame)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        return await client.ExchangeAsync(frame, deadline.Token);
    }
}
finally
{
    CryptographicOperations.ZeroMemory(secret);
}

byte[] MakeFrame(long index, byte[] bytes) => PullExchangeProtocol.SealFrame(transfer, secret,
    PullExchangeProtocol.Pack(new PullCommand(PullExchangeProtocol.StorePart, index), bytes));

static void CheckPacedRetransmission()
{
    var ack = new List<byte[]>();
    var sender = new kcp2k.Kcp(PullUdpWire.Conversation,
        (_, _) => throw new InvalidOperationException("PUSH entered the control queue."), pacedDataOutput: true);
    var receiver = new kcp2k.Kcp(PullUdpWire.Conversation, (bytes, length) => ack.Add(bytes.AsSpan(0, length).ToArray()));
    sender.SetNoDelay(1, 10, 3, nocwnd: true);
    receiver.SetNoDelay(1, 10, 3, nocwnd: true);

    byte[] body = new byte[sender.mss + 1];
    Require(sender.Send(body, 0, body.Length) == 0, "Could not queue the two KCP fragments.");
    sender.Update(100);
    var first = sender.snd_buf[0];
    uint firstSerial = first.sn;
    for (uint now = 200; now <= 800; now += 200)
    {
        sender.Update(now);
        Require(sender.HasPacedData(now) && !sender.TrySendPacedData(now, (bytes, _) =>
            ReadSerial(bytes) != firstSerial), "Socket backpressure changed the pending serial.");
        Require(first.xmit == 0 && first.ts == 100 && sender.xmit == 0,
            "An unsent fragment acquired a timestamp or consumed a retransmission.");
    }

    const uint firstHandoff = 1_000;
    Require(sender.TrySendPacedData(firstHandoff, (bytes, length) => Receive(bytes, length, firstSerial)) &&
        sender.TrySendPacedData(firstHandoff, (bytes, length) => Receive(bytes, length, firstSerial + 1)) &&
        !sender.HasPacedData(firstHandoff), "Each pending fragment must hand off once.");
    Require(first.xmit == 1 && first.ts == firstHandoff && !sender.HasPacedData(first.resendts - 1),
        "The initial RTO did not start at socket handoff.");
    uint firstDue = first.resendts;
    Require(sender.HasPacedData(firstDue) && !sender.TrySendPacedData(firstDue, (_, _) => false) &&
        first.xmit == 1 && first.ts == firstHandoff && sender.xmit == 0, "Backpressure counted as a retry.");

    uint retryHandoff = firstDue + 500;
    Require(sender.TrySendPacedData(retryHandoff, (bytes, _) => ReadSerial(bytes) == firstSerial) &&
        first.xmit == 2 && first.ts == retryHandoff && sender.xmit == 1,
        "A genuinely lost ACK must trigger a new handoff for the original serial.");
    uint ackArrival = first.resendts;
    Require(sender.HasPacedData(ackArrival), "The blocked socket must have a stale retry to cancel.");
    receiver.Update(firstHandoff + 1);
    foreach (byte[] bytes in ack)
        Require(sender.InputAt(bytes, 0, bytes.Length, ackArrival) == 0, "Could not process the delayed ACK.");
    Require(ack.Count > 0 && sender.WaitSnd == 0 && !sender.HasPacedData(ackArrival) &&
        !sender.TrySendPacedData(ackArrival, (_, _) => throw new InvalidOperationException("ACKed retry reached the socket.")),
        "The delayed ACK did not cancel the pending retries.");
    Console.WriteLine("KCP_PACED_RETRANSMISSION PASS blocked_first_send=4 actual_retries=1 stale_retry_sent=0");

    static uint ReadSerial(byte[] bytes) => BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(12));

    bool Receive(byte[] bytes, int length, uint serial) =>
        ReadSerial(bytes) == serial && receiver.InputAt(bytes, 0, length, firstHandoff) == 0;
}

long ReadReply(byte[] reply, byte[] request)
{
    byte[] plain = PullExchangeProtocol.OpenFrame(transfer, secret, reply, PullExchangeProtocol.ReadNonce(request));
    var progress = PullExchangeProtocol.Unpack<PullProgress>(plain, out byte[] payload);
    Require(progress.Error == 0 && payload.Length == 0, "Invalid test reply.");
    return progress.NextPart;
}

static void Require(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}

static async Task CheckUploadWindowAsync()
{
    const int segmentPayloadBytes = 1123;
    string transfer = ExchangeProtocol.CreateRequestId();
    byte[] secret = RandomNumberGenerator.GetBytes(32);
    var firstBody = new byte[PullSpool.PartBytes];
    var secondBody = new byte[PullSpool.PartBytes];
    var random = new Random(20261112);
    random.NextBytes(firstBody);
    random.NextBytes(secondBody);
    byte[][] payloads = [[0], firstBody, secondBody, [3], [4], [5]];
    byte[][] frames = payloads.Select((body, part) => PullExchangeProtocol.SealFrame(transfer, secret,
        PullExchangeProtocol.Pack(new PullCommand(PullExchangeProtocol.StorePart, part), body))).ToArray();
    var firstDispatch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var allowFirstReply = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var canceledDispatch = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var allowCanceledReply = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    var acceptedBeforeCancel = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
    // Два полных кадра при 30 датаграммах/с занимают больше 15 секунд.
    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
    int dispatches = 0;
    int windowReplies = 0;
    int progress = 0;
    try
    {
        await using var receiver = new PullUdpServer(new IPEndPoint(IPAddress.Loopback, 0),
            id => id == transfer ? secret.ToArray() : null,
            async (frame, _, token) =>
            {
                int index = Interlocked.Increment(ref dispatches) - 1;
                Require(index < frames.Length && frame.AsSpan().SequenceEqual(frames[index]), "Window dispatch out of order.");
                if (index == 1)
                {
                    firstDispatch.SetResult();
                    await allowFirstReply.Task.WaitAsync(token);
                }
                if (index == 4)
                {
                    canceledDispatch.SetResult();
                    await allowCanceledReply.Task.WaitAsync(token);
                }
                return PullExchangeProtocol.SealFrame(transfer, secret, PullExchangeProtocol.Pack(new PullProgress(index + 1)),
                    PullExchangeProtocol.ReadNonce(frame));
            });
        await using var link = new Link(receiver.LocalEndpoint, 320);
        await using var client = new PullUdpClient("127.0.0.1", link.Port, transfer, secret);
        Require(client.SupportsUploadWindow, "KCP upload window is unavailable.");
        VerifyReply(0, await client.ExchangeAsync(frames[0], deadline.Token));

        Task window = client.ExchangeUploadWindowAsync([frames[1], frames[2]], (index, response) =>
        {
            Require(index == windowReplies, "Window callbacks were out of order.");
            VerifyReply(index + 1, response);
            Interlocked.Increment(ref windowReplies);
        }, () => Interlocked.Increment(ref progress), deadline.Token);
        await firstDispatch.Task.WaitAsync(deadline.Token);
        int secondFrameSequence = FragmentCount(frames[0]) + FragmentCount(frames[1]);
        while (link.HighestForwardedPushSequence < secondFrameSequence)
        {
            if (window.IsCompleted)
                await window;
            await Task.Delay(10, deadline.Token);
        }
        Require(windowReplies == 0 && Volatile.Read(ref dispatches) == 2,
            "The second frame must be in flight while the first reply is held and dispatch remains ordered.");
        allowFirstReply.SetResult();
        await window;
        Require(windowReplies == 2 && link.EpochCount == 1 && link.ClientSocketCount == 1 && progress > 0,
            "Window failed to retain the healthy epoch or report authenticated progress.");
        Console.WriteLine($"KCP_UPLOAD_WINDOW PASS epochs={link.EpochCount} sockets={link.ClientSocketCount} replies={windowReplies} second_in_flight_before_first_reply=true");

        using var canceled = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token);
        Task interrupted = client.ExchangeUploadWindowAsync([frames[3], frames[4]], (index, response) =>
        {
            Require(index == 0, "Canceled window consumed an unacknowledged reply.");
            VerifyReply(3, response);
            acceptedBeforeCancel.SetResult();
        }, () => { }, canceled.Token);
        await Task.WhenAll(acceptedBeforeCancel.Task, canceledDispatch.Task).WaitAsync(deadline.Token);
        canceled.Cancel();
        try
        {
            await interrupted;
            throw new InvalidOperationException("Window should stop while the second reply is withheld.");
        }
        catch (OperationCanceledException) when (canceled.IsCancellationRequested) { }
        allowCanceledReply.SetResult();
        VerifyReply(5, await client.ExchangeAsync(frames[5], deadline.Token));
        Require(link.EpochCount == 2 && Volatile.Read(ref dispatches) == frames.Length,
            "The next command reused a canceled window or accepted its stale reply.");
        Console.WriteLine($"KCP_UPLOAD_WINDOW_CANCEL PASS epochs={link.EpochCount} dispatches={dispatches}");
    }
    finally { CryptographicOperations.ZeroMemory(secret); }

    static int FragmentCount(byte[] frame) => (frame.Length + segmentPayloadBytes - 1) / segmentPayloadBytes;

    void VerifyReply(int part, byte[] frame)
    {
        byte[] plaintext = PullExchangeProtocol.OpenFrame(transfer, secret, frame, PullExchangeProtocol.ReadNonce(frames[part]));
        try
        {
            var result = PullExchangeProtocol.Unpack<PullProgress>(plaintext, out byte[] data);
            Require(result is { Error: 0 } && result.NextPart == part + 1 && data.Length == 0, "Window reply mismatched its command.");
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }
}

static async Task CheckIdleProgressAsync()
{
    string transferId = ExchangeProtocol.CreateRequestId();
    byte[] secret = RandomNumberGenerator.GetBytes(32);
    byte[] body = RandomNumberGenerator.GetBytes(PullSpool.PartBytes);
    byte[] frame = PullExchangeProtocol.SealFrame(transferId, secret,
        PullExchangeProtocol.Pack(new PullCommand(PullExchangeProtocol.StorePart, 0), body));
    int dispatches = 0;
    int progressCount = 0;
    try
    {
        await using var receiver = new PullUdpServer(new IPEndPoint(IPAddress.Loopback, 0),
            id => id == transferId ? secret.ToArray() : null,
            (received, _, token) =>
            {
                token.ThrowIfCancellationRequested();
                Require(received.AsSpan().SequenceEqual(frame), "KCP changed the signed frame.");
                Interlocked.Increment(ref dispatches);
                var reply = PullExchangeProtocol.SealFrame(transferId, secret, PullExchangeProtocol.Pack(new PullProgress(1)),
                    PullExchangeProtocol.ReadNonce(received));
                return Task.FromResult<byte[]?>(reply);
            });
        await using var link = new Link(receiver.LocalEndpoint, 28);
        await using var client = new PullUdpClient("127.0.0.1", link.Port, transferId, secret);
        var idle = TimeSpan.FromSeconds(3);
        using var ceiling = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var attempt = CancellationTokenSource.CreateLinkedTokenSource(ceiling.Token);
        attempt.CancelAfter(idle);
        var watch = Stopwatch.StartNew();
        byte[] reply = await client.ExchangeAsync(frame, attempt.Token, () =>
        {
            progressCount++;
            attempt.CancelAfter(idle);
        });
        byte[] plaintext = PullExchangeProtocol.OpenFrame(transferId, secret, reply, PullExchangeProtocol.ReadNonce(frame));
        Require(PullExchangeProtocol.Unpack<PullProgress>(plaintext, out var data).NextPart == 1 && data.Length == 0 &&
            watch.Elapsed > idle && progressCount > 1 && link.EpochCount == 1 && dispatches == 1,
            "A slow active KCP frame did not complete in one attempt.");
        Console.WriteLine($"KCP_IDLE_PROGRESS=PASS elapsed_ms={watch.ElapsedMilliseconds} progress_events={progressCount} dispatches={dispatches}");
    }
    finally { CryptographicOperations.ZeroMemory(secret); }
}

static async Task CheckPartialResponseAsync()
{
    string transferId = ExchangeProtocol.CreateRequestId();
    byte[] secret = RandomNumberGenerator.GetBytes(32);
    byte[] body = new byte[PullSpool.PartBytes];
    new Random(20261112).NextBytes(body);
    byte[] command = PullExchangeProtocol.Pack(new PullCommand(PullExchangeProtocol.FetchPart, 0), []);
    byte[] frame = PullExchangeProtocol.SealFrame(transferId, secret, command);
    byte[] reply = PullExchangeProtocol.SealFrame(transferId, secret,
        PullExchangeProtocol.Pack(new PullProgress(0), body), PullExchangeProtocol.ReadNonce(frame));
    int dispatches = 0;
    try
    {
        await using var receiver = new PullUdpServer(new IPEndPoint(IPAddress.Loopback, 0),
            id => id == transferId ? secret.ToArray() : null,
            (incoming, _, token) =>
            {
                token.ThrowIfCancellationRequested();
                Require(incoming.AsSpan().SequenceEqual(frame), "The received FetchPart command changed.");
                Interlocked.Increment(ref dispatches);
                return Task.FromResult<byte[]?>(reply);
            });
        await using var link = new Link(receiver.LocalEndpoint, 28, holdReverseFragments: true);
        await using var client = new PullUdpClient("127.0.0.1", link.Port, transferId, secret);

        await ExpectTimeoutAsync();
        Require(link.AckedOutOfOrderResponse && link.HeldResponseCount > 0 &&
            link.EpochCount == 1 && Volatile.Read(ref dispatches) == 1,
            $"No partial reply at first timeout: ack={link.AckedOutOfOrderResponse}, held={link.HeldResponseCount}, hellos={link.Hellos}, epochs={link.EpochCount}, dispatches={dispatches}.");
        Console.WriteLine($"KCP_PARTIAL_REPLY first_timeout acked_out_of_order=true held_fragments={link.HeldResponseCount}");
#if CHECK_REPLY_PROGRESS
        Require(client.ReceivedReplyProgress, "The accepted out-of-order segment must report new reply progress.");
#endif

        await Task.Delay(TimeSpan.FromSeconds(2));
        await ExpectTimeoutAsync();
        Require(link.EpochCount == 1 && link.ClientSocketCount == 1 && Volatile.Read(ref dispatches) == 1,
            $"The pending partial reply restarted the path: epochs={link.EpochCount}, sockets={link.ClientSocketCount}, dispatches={dispatches}.");
#if CHECK_REPLY_PROGRESS
        Require(!client.ReceivedReplyProgress, "Buffered fragments alone must not report progress again.");
        Console.WriteLine("KCP_PARTIAL_REPLY progress_signal=first_true_second_false");
#endif

        await Task.Delay(TimeSpan.FromSeconds(4));
        // После снятия блокировки остатку кадра нужно несколько секунд при темпе 30 датаграмм/с.
        Task<byte[]> finalAttempt = AttemptAsync(TimeSpan.FromSeconds(15));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        link.ReleaseReverseFragments();
        byte[] received = await finalAttempt;
        byte[] plain = PullExchangeProtocol.OpenFrame(transferId, secret, received, PullExchangeProtocol.ReadNonce(frame));
        try
        {
            var progress = PullExchangeProtocol.Unpack<PullProgress>(plain, out byte[] payload);
            Require(progress.Error == 0 && progress.NextPart == 0 && payload.AsSpan().SequenceEqual(body) &&
                link.EpochCount == 1 && link.ClientSocketCount == 1 && Volatile.Read(ref dispatches) == 1,
                "The complete response must authenticate on the original socket and epoch after a single FetchPart dispatch.");
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
#if CHECK_REPLY_PROGRESS
        Require(!client.ReceivedReplyProgress, "The signal describes a timed-out attempt and clears on success.");
#endif
        Console.WriteLine($"KCP_PARTIAL_REPLY PASS epochs={link.EpochCount} sockets={link.ClientSocketCount} dispatches={dispatches} response_bytes={body.Length}");

        async Task<byte[]> AttemptAsync(TimeSpan timeout)
        {
            using var deadline = new CancellationTokenSource(timeout);
            return await client.ExchangeAsync(frame, deadline.Token);
        }

        async Task ExpectTimeoutAsync()
        {
            try
            {
                _ = await AttemptAsync(TimeSpan.FromSeconds(3));
                throw new InvalidOperationException("The response completed while its remaining fragments were still held.");
            }
            catch (OperationCanceledException) { }
        }
    }
    finally { CryptographicOperations.ZeroMemory(secret); }
}

static async Task CheckLostResponseAsync()
{
    string transferId = ExchangeProtocol.CreateRequestId();
    byte[] secret = RandomNumberGenerator.GetBytes(32);
    byte[] command = PullExchangeProtocol.Pack(new PullCommand(PullExchangeProtocol.StorePart, 0), new byte[1024]);
    byte[] frame = PullExchangeProtocol.SealFrame(transferId, secret, command);
    byte[]? cachedReply = null;
    int wireDispatches = 0;
    int commits = 0;
    try
    {
        await using var receiver = new PullUdpServer(new IPEndPoint(IPAddress.Loopback, 0),
            id => id == transferId ? secret.ToArray() : null,
            (incoming, _, token) =>
            {
                token.ThrowIfCancellationRequested();
                Require(incoming.AsSpan().SequenceEqual(frame), "The repeat changed the sealed command.");
                Interlocked.Increment(ref wireDispatches);
                if (cachedReply is null)
                {
                    Interlocked.Increment(ref commits);
                    byte[] responseBytes = PullExchangeProtocol.Pack(new PullProgress(1));
                    cachedReply = PullExchangeProtocol.SealFrame(transferId, secret, responseBytes,
                        PullExchangeProtocol.ReadNonce(frame));
                }
                return Task.FromResult<byte[]?>(cachedReply);
            });
        await using var link = new Link(receiver.LocalEndpoint, 28, dropFirstEpochResponses: true);
        await using var client = new PullUdpClient("127.0.0.1", link.Port, transferId, secret);
        try
        {
            _ = await AttemptAsync();
            throw new InvalidOperationException("The dropped application reply should have timed out.");
        }
        catch (OperationCanceledException)
        {
            Require(wireDispatches == 1 && commits == 1 && link.DroppedResponseCount > 0 && link.EpochCount == 1,
                "The first UDP command must reach the receiver while its application reply is dropped.");
#if CHECK_REPLY_PROGRESS
            Require(!client.ReceivedReplyProgress, "ACK-only traffic must not report new reply progress.");
#endif
        }
        await Task.Delay(TimeSpan.FromSeconds(2));
        byte[] response = await AttemptAsync();
        byte[] plain = PullExchangeProtocol.OpenFrame(transferId, secret, response, PullExchangeProtocol.ReadNonce(frame));
        var progress = PullExchangeProtocol.Unpack<PullProgress>(plain, out byte[] body);
        Require(progress.Error == 0 && progress.NextPart == 1 && body.Length == 0 &&
            wireDispatches == 2 && commits == 1 && link.EpochCount == 2,
            "A fully sent command with a lost reply must reopen once and retrieve the cached commit.");
        Console.WriteLine($"KCP_LOST_RESPONSE PASS epochs={link.EpochCount} wire_dispatches={wireDispatches} commits={commits} dropped_replies={link.DroppedResponseCount}");

        async Task<byte[]> AttemptAsync()
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            return await client.ExchangeAsync(frame, deadline.Token);
        }
    }
    finally
    {
        CryptographicOperations.ZeroMemory(secret);
    }
}

sealed class Link : IAsyncDisposable
{
    private const int DataKind = 5;
    private const int Push = 81;
    private const int Ack = 82;
    private const uint OutOfOrderResponseSequence = 1;
    private readonly Socket socket = new(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
    {
        Blocking = false,
        ReceiveBufferSize = 256 * 1024,
        SendBufferSize = 256 * 1024
    };
    private readonly IPEndPoint receiver;
    private readonly long packetInterval;
    private readonly bool dropFirstEpochResponses;
    private readonly CancellationTokenSource stop = new();
    private readonly Task pump;
    private readonly Dictionary<ulong, IPEndPoint> routes = [];
    private readonly HashSet<IPEndPoint> clientSockets = [];
    private readonly HashSet<(ulong Epoch, uint Sequence)> shapedPushes = [];
    private readonly HashSet<(ulong Epoch, uint Sequence)> responsePushes = [];
    private readonly PriorityQueue<(byte[] Data, IPEndPoint Target), long> pending = new();
    private readonly Dictionary<(ulong Epoch, uint Sequence), (byte[] Data, IPEndPoint Target)> heldResponses = [];
    private long nextForward;
    private ulong initialEpoch;
    private byte[]? lastResponse;
    private int replayArmed;
    private int staleReplayCount;
    private int hellos;
    private int forwardedData;
    private long highestForwardedPushSequence = -1;
    private int epochCount;
    private int clientSocketCount;
    private int uniqueResponseCount;
    private int droppedResponseCount;
    private int releaseReverseFragments;
    private int heldResponseCount;
    private int ackedOutOfOrderResponse;

    public Link(IPEndPoint receiver, int packetsPerSecond, bool dropFirstEpochResponses = false,
        bool holdReverseFragments = false)
    {
        this.receiver = receiver;
        this.dropFirstEpochResponses = dropFirstEpochResponses;
        releaseReverseFragments = holdReverseFragments ? 0 : 1;
        packetInterval = Stopwatch.Frequency / packetsPerSecond;
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        Port = ((IPEndPoint)socket.LocalEndPoint!).Port;
        pump = Task.Run(PumpAsync);
    }

    public int Port { get; }
    public int EpochCount => Volatile.Read(ref epochCount);
    public int ClientSocketCount => Volatile.Read(ref clientSocketCount);
    public int Hellos => Volatile.Read(ref hellos);
    public int ForwardedData => Volatile.Read(ref forwardedData);
    public long HighestForwardedPushSequence => Volatile.Read(ref highestForwardedPushSequence);
    public int StaleReplayCount => Volatile.Read(ref staleReplayCount);
    public int UniqueResponseCount => Volatile.Read(ref uniqueResponseCount);
    public int DroppedResponseCount => Volatile.Read(ref droppedResponseCount);
    public int HeldResponseCount => Volatile.Read(ref heldResponseCount);
    public bool AckedOutOfOrderResponse => Volatile.Read(ref ackedOutOfOrderResponse) != 0;
    public void ArmStaleReplay() => Volatile.Write(ref replayArmed, 1);
    public void ReleaseReverseFragments() => Volatile.Write(ref releaseReverseFragments, 1);

    public async Task WaitForResponseAsync(int count)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        while (UniqueResponseCount < count)
            await Task.Delay(10, deadline.Token);
    }

    private async Task PumpAsync()
    {
        var buffer = new byte[1201];
        EndPoint remote = new IPEndPoint(IPAddress.Any, 0);
        long delay = Stopwatch.Frequency * 30 / 1000;
        try
        {
            while (!stop.IsCancellationRequested)
            {
                for (int count = 0; count < 128 && socket.Poll(0, SelectMode.SelectRead); count++)
                {
                    int length;
                    try { length = socket.ReceiveFrom(buffer, ref remote); }
                    catch (SocketException error) when (error.SocketErrorCode == SocketError.ConnectionReset)
                    {
                        // Windows surfaces an ICMP for the deliberately retired client path.
                        continue;
                    }
                    var endpoint = (IPEndPoint)remote;
                    if (length < 53 || !buffer.AsSpan(0, 4).SequenceEqual("BPK1"u8))
                        throw new InvalidDataException("Unexpected datagram in isolated regression.");
                    int kind = buffer[4];
                    ulong epoch = BinaryPrimitives.ReadUInt64BigEndian(buffer.AsSpan(21, 8));
                    uint pushSequence = 0;
                    bool push = kind == DataKind && TryReadSegment(buffer.AsSpan(0, length), Push, out pushSequence);
                    long now = Stopwatch.GetTimestamp();
                    if (receiver.Equals(endpoint))
                    {
                        if (!routes.TryGetValue(epoch, out var target))
                            throw new InvalidDataException("Unknown receiver path.");
                        if (push && dropFirstEpochResponses && epoch == initialEpoch)
                        {
                            Interlocked.Increment(ref droppedResponseCount);
                            continue;
                        }
                        byte[] copy = buffer.AsSpan(0, length).ToArray();
                        if (push && Volatile.Read(ref releaseReverseFragments) == 0 && pushSequence != OutOfOrderResponseSequence)
                        {
                            // Permit SN 1 while withholding SN 0 and the rest. The client
                            // must retain data from the out-of-order buffer across the retry.
                            heldResponses[(epoch, pushSequence)] = (copy, target);
                            Volatile.Write(ref heldResponseCount, heldResponses.Count);
                            continue;
                        }
                        if (push && responsePushes.Add((epoch, pushSequence)))
                        {
                            lastResponse = copy;
                            Volatile.Write(ref uniqueResponseCount, responsePushes.Count);
                        }
                        pending.Enqueue((copy, target), now + delay);
                        continue;
                    }

                    if (kind == DataKind && Volatile.Read(ref releaseReverseFragments) == 0 &&
                        TryReadSegment(buffer.AsSpan(0, length), Ack, out uint acknowledged) && acknowledged == OutOfOrderResponseSequence)
                        Volatile.Write(ref ackedOutOfOrderResponse, 1);

                    if (kind == 1)
                    {
                        Interlocked.Increment(ref hellos);
                        if (routes.Count == 0)
                            initialEpoch = epoch;
                        routes[epoch] = endpoint;
                        clientSockets.Add(endpoint);
                        Volatile.Write(ref epochCount, routes.Count);
                        Volatile.Write(ref clientSocketCount, clientSockets.Count);
                    }
                    if (push && Interlocked.Exchange(ref replayArmed, 0) == 1)
                    {
                        if (lastResponse is null)
                            throw new InvalidDataException("No earlier PUSH response to replay.");
                        pending.Enqueue((lastResponse, endpoint), now);
                        Interlocked.Increment(ref staleReplayCount);
                    }
                    long due = now + delay;
                    if (push)
                    {
                        // A FIFO pacer models a fixed forward ceiling with no reverse loss.
                        // Sending an already queued KCP segment again cannot improve it.
                        if (!shapedPushes.Add((epoch, pushSequence)))
                            continue;
                        due = Math.Max(due, nextForward);
                        nextForward = due + packetInterval;
                    }
                    pending.Enqueue((buffer.AsSpan(0, length).ToArray(), receiver), due);
                }
                if (heldResponses.Count > 0 && Volatile.Read(ref releaseReverseFragments) != 0)
                {
                    long due = Stopwatch.GetTimestamp() + delay;
                    foreach (var held in heldResponses.Values)
                        pending.Enqueue(held, due);
                    heldResponses.Clear();
                }
                while (pending.TryPeek(out var current, out long due) && due <= Stopwatch.GetTimestamp())
                {
                    pending.Dequeue();
                    if (socket.SendTo(current.Data, current.Target) != current.Data.Length)
                        throw new IOException("Loopback relay failed.");
                    if (receiver.Equals(current.Target) && current.Data[4] == DataKind)
                    {
                        Interlocked.Increment(ref forwardedData);
                        if (TryReadSegment(current.Data, Push, out uint sequence))
                            Volatile.Write(ref highestForwardedPushSequence, Math.Max(highestForwardedPushSequence, sequence));
                    }
                }
                await Task.Delay(1, stop.Token);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
    }

    private static bool TryReadSegment(ReadOnlySpan<byte> datagram, byte command, out uint sequence)
    {
        // BPK1 has a 37-byte transport header and a 16-byte tag. KCP may
        // coalesce a zero-length ACK with the following PUSH in a datagram.
        ReadOnlySpan<byte> segments = datagram[37..^16];
        while (segments.Length >= 24)
        {
            uint length = BinaryPrimitives.ReadUInt32LittleEndian(segments[20..]);
            if (length > segments.Length - 24)
                break;
            if (segments[4] == command)
            {
                sequence = BinaryPrimitives.ReadUInt32LittleEndian(segments[12..]);
                return true;
            }
            segments = segments[(24 + (int)length)..];
        }
        sequence = 0;
        return false;
    }

    public async ValueTask DisposeAsync()
    {
        stop.Cancel();
        try { await pump; }
        finally
        {
            socket.Dispose();
            stop.Dispose();
        }
    }
}
