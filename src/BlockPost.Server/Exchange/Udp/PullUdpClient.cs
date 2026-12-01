using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace BlockPost.Exchange;

public sealed class PullUdpClient : IPullDatagramExchange
{
    private const int PollMilliseconds = PullUdpPacer.PollMilliseconds;
    private const int HandshakeRetryMilliseconds = 200;
    private static long nextEpoch = DateTime.UtcNow.Ticks;
    private readonly string host;
    private readonly int port;
    private readonly Guid transfer;
    private readonly PullUdpKeys keys;
    private readonly SemaphoreSlim gate = new(1, 1);
    private readonly CancellationTokenSource stop = new();
    private readonly CancellationToken stopped;
    private readonly byte[] input = new byte[PullUdpWire.DatagramBytes + 1];
    private Socket? socket;
    private PullUdpChannel? channel;
    private byte[]? pendingFrame;
    private PullUdpPacer pacer = new();
    private ulong epoch;
    private int addressIndex;
    private int disposed;

    public bool ReceivedReplyProgress { get; private set; }
    public bool SupportsUploadWindow => true;

    public PullUdpClient(string host, int port, string transferId, byte[] transferSecret)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        ArgumentNullException.ThrowIfNull(transferSecret);
        if (port is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(port));
        PullExchangeProtocol.RequireIdentifier(transferId);
        transfer = Guid.ParseExact(transferId, "N");
        keys = new PullUdpKeys(transfer, transferSecret);
        this.host = host;
        this.port = port;
        stopped = stop.Token;
    }

    public Task<byte[]> ExchangeAsync(byte[] frame, CancellationToken cancellationToken) =>
        ExchangeCoreAsync(frame, cancellationToken, null);

    public Task<byte[]> ExchangeAsync(byte[] frame, CancellationToken cancellationToken, Action observeProgress) =>
        ExchangeCoreAsync(frame, cancellationToken, observeProgress);

    public async Task ExchangeUploadWindowAsync(IReadOnlyList<byte[]> frames, Action<int, byte[]> onReply,
        Action observeProgress, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(frames);
        ArgumentNullException.ThrowIfNull(onReply);
        ArgumentNullException.ThrowIfNull(observeProgress);
        if (frames.Count != PullExchangeProtocol.UploadWindowSize)
            throw new ArgumentException("Окно загрузки UDP BlockPost требует ровно две команды.", nameof(frames));
        byte[] first = frames[0];
        byte[] second = frames[1];
        ArgumentNullException.ThrowIfNull(first);
        ArgumentNullException.ThrowIfNull(second);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

        using var request = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, stopped);
        var token = request.Token;
        await gate.WaitAsync(token);
        try
        {
            ReceivedReplyProgress = false;
            if (pendingFrame is not null || channel is { HasUnacknowledgedData: true } or { BufferedReceiveSegments: > 0 })
                ResetPath();
            if (channel is null)
                await OpenAsync(token);
            var current = channel!;
            // KCP упорядочивает обе команды и ответы в одном канале. Получатель
            // записывает части последовательно, пока уже идут сегменты второй.
            current.Send(first);
            current.Send(second);

            int replied = 0;
            while (replied < PullExchangeProtocol.UploadWindowSize)
            {
                token.ThrowIfCancellationRequested();
                PumpInput(current, observeProgress);
                while (replied < PullExchangeProtocol.UploadWindowSize && current.Receive() is { } response)
                {
                    token.ThrowIfCancellationRequested();
                    onReply(replied++, response);
                    current.Flush();
                }
                Drain(current);
                if (replied < PullExchangeProtocol.UploadWindowSize)
                    await Task.Delay(PollMilliseconds, token);
            }
            ReceivedReplyProgress = false;
        }
        catch
        {
            // Известные подтверждения остаются у вызывающего кода. Новый путь не
            // должен отдать ответ от незавершённой пары следующей команде.
            ResetPath();
            throw;
        }
        finally { gate.Release(); }
    }

    private async Task<byte[]> ExchangeCoreAsync(byte[] frame, CancellationToken cancellationToken, Action? observeProgress)
    {
        ArgumentNullException.ThrowIfNull(frame);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);
        using var request = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, stopped);
        var token = request.Token;
        await gate.WaitAsync(token);
        try
        {
            ReceivedReplyProgress = false;
            // Если прошлая команда уже завершилась по HTTP(S), не отдаём
            // её запоздалый ответ новой команде через тот же канал.
            if (pendingFrame is not null && !ReferenceEquals(pendingFrame, frame))
                ResetPath();
            if (channel is null)
                await OpenAsync(token);
            var current = channel!;
            bool resuming = pendingFrame is not null;
            if (!resuming)
            {
                current.Send(frame);
                pendingFrame = frame;
            }
            while (true)
            {
                token.ThrowIfCancellationRequested();
                PumpInput(current, observeProgress);
                if (current.Receive() is { } response)
                {
                    current.Flush();
                    Drain(current);
                    pendingFrame = null;
                    ReceivedReplyProgress = false;
                    token.ThrowIfCancellationRequested();
                    return response;
                }
                if (resuming)
                {
                    resuming = false;
                    // Полностью подтверждённую команду повторяем в новой эпохе,
                    // только если в старой нет ни одного фрагмента её ответа.
                    if (!current.HasUnacknowledgedData && current.BufferedReceiveSegments == 0)
                    {
                        ResetPath();
                        await OpenAsync(token);
                        current = channel!;
                        current.Send(frame);
                        pendingFrame = frame;
                    }
                }
                Drain(current);
                await Task.Delay(PollMilliseconds, token);
            }
        }
        catch (OperationCanceledException) when (pendingFrame is not null && !stopped.IsCancellationRequested)
        {
            // Истёк срок одной попытки. При повторе этой же команды используем
            // прежний сокет, очередь KCP и уже полученные подтверждения.
            throw;
        }
        catch
        {
            ResetPath();
            throw;
        }
        finally { gate.Release(); }
    }

    private void PumpInput(PullUdpChannel current, Action? observeProgress)
    {
        int bufferedSegments = current.BufferedReceiveSegments;
        for (int count = 0; count < 64 && TryReceive(out int length); count++)
        {
            if (TryRead(length, out var header) && header.Kind == PullUdpWire.Kind.Data)
                current.Input(input, length, header.Sequence);
        }
        // ACK и повтор уже принятого сегмента не увеличивают число
        // сохранённых фрагментов ответа, в том числе полученных вне порядка.
        bool receivedNewSegments = current.BufferedReceiveSegments > bufferedSegments;
        ReceivedReplyProgress |= receivedNewSegments;
        bool receivedAcknowledgment = current.Update();
        // После проверки MAC и номера UDP-пакета только новый ACK или
        // принятый фрагмент могут продлить окно работы текущей команды.
        if (receivedAcknowledgment || receivedNewSegments)
            observeProgress?.Invoke();
        if (current.IsDead)
            throw new IOException("UDP-канал BlockPost потерял связь.");
    }

    private async Task OpenAsync(CancellationToken token)
    {
        var addresses = await Dns.GetHostAddressesAsync(host, token);
        var eligible = addresses.Where(address => address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            .OrderBy(address => address.AddressFamily != AddressFamily.InterNetwork).Take(8).ToArray();
        if (eligible.Length == 0)
            throw new SocketException((int)SocketError.HostNotFound);

        var destination = eligible[(int)((uint)addressIndex++ % eligible.Length)];
        socket = new Socket(destination.AddressFamily, SocketType.Dgram, ProtocolType.Udp) { Blocking = false };
        socket.Connect(new IPEndPoint(destination, port));
        epoch = unchecked((ulong)Interlocked.Increment(ref nextEpoch));
        var hello = new PullUdpWire.Header(PullUdpWire.Kind.Hello, transfer, epoch, 0);
        byte[] outgoing = PullUdpWire.Encode(hello, new byte[PullUdpWire.CookieBytes], keys.ToServer);
        byte[]? cookie = null;
        long nextSend = long.MinValue;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            for (int count = 0; count < 64 && TryReceive(out int length); count++)
            {
                if (!TryRead(length, out var header))
                    continue;
                if (header.Kind == PullUdpWire.Kind.Challenge && cookie is null)
                {
                    cookie = input.AsSpan(PullUdpWire.HeaderBytes, PullUdpWire.CookieBytes).ToArray();
                    outgoing = PullUdpWire.Encode(hello with { Kind = PullUdpWire.Kind.Open }, cookie, keys.ToServer);
                    nextSend = long.MinValue;
                }
                else if (header.Kind == PullUdpWire.Kind.Ready && cookie is not null &&
                         input.AsSpan(PullUdpWire.HeaderBytes, PullUdpWire.CookieBytes).SequenceEqual(cookie))
                {
                    channel = new PullUdpChannel(transfer, epoch, keys.ToServer);
                    pacer = new PullUdpPacer();
                    return;
                }
            }
            long now = Environment.TickCount64;
            if (now >= nextSend)
            {
                TrySend(outgoing);
                nextSend = now + HandshakeRetryMilliseconds;
            }
            await Task.Delay(PollMilliseconds, token);
        }
    }

    private bool TryRead(int length, out PullUdpWire.Header header) =>
        PullUdpWire.TryReadHeader(input, length, out header) && header.Transfer == transfer && header.Epoch == epoch &&
        PullUdpWire.Verify(input, length, keys.ToClient);

    private bool TryReceive(out int length)
    {
        length = 0;
        if (!socket!.Poll(0, SelectMode.SelectRead))
            return false;
        try { length = socket.Receive(input); }
        catch (SocketException error) when (error.SocketErrorCode is SocketError.MessageSize or SocketError.WouldBlock)
        {
            return false;
        }
        return true;
    }

    private bool TrySend(byte[] packet)
    {
        try { return socket!.Send(packet) == packet.Length; }
        catch (SocketException error) when (error.SocketErrorCode is SocketError.WouldBlock or SocketError.NoBufferSpaceAvailable)
        {
            return false;
        }
    }

    private void Drain(PullUdpChannel current)
    {
        Func<byte[], bool> send = TrySend;
        while (current.HasOutput && pacer.TryTake())
        {
            if (!current.TrySendOutput(send))
                return;
        }
    }

    private void ResetPath()
    {
        socket?.Dispose();
        socket = null;
        channel = null;
        pendingFrame = null;
        ReceivedReplyProgress = false;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref disposed, 1) != 0)
            return;
        stop.Cancel();
        await gate.WaitAsync();
        try
        {
            ResetPath();
            keys.Dispose();
            CryptographicOperations.ZeroMemory(input);
            stop.Dispose();
        }
        finally { gate.Release(); }
    }
}
