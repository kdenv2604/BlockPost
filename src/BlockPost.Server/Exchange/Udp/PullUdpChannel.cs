using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using kcp2k;

namespace BlockPost.Exchange;

// KCP and its socket are driven by one loop. No attacker-controlled input is passed to KCP
// before the outer authentication, replay window and segment bounds are checked.
internal sealed class PullUdpChannel
{
    private const int MaximumQueuedControlDatagrams = 64;
    private const int ReplayWindow = 256;
    private const int MaximumSegmentData = PullUdpWire.KcpMtu - Kcp.OVERHEAD;
    // KCP нумерует фрагменты одним байтом. Полный кадр HTTP может быть длиннее.
    private const int MaximumFrameBytes = Kcp.FRG_MAX * MaximumSegmentData;
    private const int MaximumFragments = (MaximumFrameBytes + MaximumSegmentData - 1) / MaximumSegmentData;
    private readonly Kcp kcp;
    private readonly Queue<byte[]> controlOutput = new(MaximumQueuedControlDatagrams);
    private readonly ulong[] seen = new ulong[ReplayWindow];
    private readonly PullUdpWire.Header identity;
    private readonly byte[] sendKey;
    private ulong sent;
    private ulong highest;
    private bool acknowledged;
    private bool sentControlLast;

    public PullUdpChannel(Guid id, ulong epoch, byte[] sendKey)
    {
        identity = new PullUdpWire.Header(PullUdpWire.Kind.Data, id, epoch, 0);
        this.sendKey = sendKey;
        kcp = new Kcp(PullUdpWire.Conversation, QueueControlDatagram, pacedDataOutput: true);
        kcp.SetMtu(PullUdpWire.KcpMtu);
        // Ограничиваем число неподтверждённых сегментов окном KCP,
        // а темп передачи датаграмм задаёт ограничитель перед отправкой в сокет.
        kcp.SetWindowSize(32, MaximumFragments + 1);
        kcp.SetNoDelay(1, 10, 3, nocwnd: true);
    }

    private static uint Timestamp => unchecked((uint)Environment.TickCount64);

    public bool HasOutput => !IsDead && (controlOutput.Count != 0 || kcp.HasPacedData(Timestamp));
    public bool HasUnacknowledgedData => kcp.WaitSnd != 0;
    public int BufferedReceiveSegments => kcp.rcv_queue.Count + kcp.rcv_buf.Count;
    public bool CanSend => kcp.WaitSnd <= MaximumFragments;
    public bool IsDead => kcp.state < 0;

    public bool Input(byte[] packet, int length, ulong sequence)
    {
        int payloadLength = length - PullUdpWire.HeaderBytes - PullUdpWire.TagBytes;
        if (highest >= sequence && highest - sequence >= ReplayWindow ||
            seen[sequence % ReplayWindow] == sequence ||
            !ValidSegments(packet.AsSpan(PullUdpWire.HeaderBytes, payloadLength)))
            return false;
        seen[sequence % ReplayWindow] = sequence;
        highest = Math.Max(highest, sequence);
        int before = kcp.WaitSnd;
        if (kcp.InputAt(packet, PullUdpWire.HeaderBytes, payloadLength, Timestamp) != 0)
            return false;
        acknowledged |= kcp.WaitSnd < before;
        return true;
    }

    public void Send(byte[] frame)
    {
        if (frame.Length > MaximumFrameBytes)
            throw new IOException("Кадр превышает размер сообщения UDP BlockPost.");
        RequireFrame(frame);
        if (!CanSend || kcp.Send(frame, 0, frame.Length) != 0)
            throw new IOException("Заполнено окно отправки UDP BlockPost.");
    }

    public byte[]? Receive()
    {
        int length = kcp.PeekSize();
        if (length < 0)
            return null;
        if (length is <= 44 or > MaximumFrameBytes)
            throw new CryptographicException("Некорректная длина кадра UDP BlockPost.");
        var frame = new byte[length];
        if (kcp.Receive(frame, frame.Length) != frame.Length)
            throw new IOException("Не удалось принять кадр UDP BlockPost.");
        RequireFrame(frame);
        return frame;
    }

    public bool Update()
    {
        kcp.Update(Timestamp);
        bool receivedAcknowledgment = acknowledged;
        acknowledged = false;
        return receivedAcknowledgment;
    }

    public void Flush() => kcp.Flush();

    public bool TrySendOutput(Func<byte[], bool> send)
    {
        uint now = Timestamp;
        // Give ACKs the first slot. Alternate while both queues are ready so
        // sustained control traffic cannot consume every pacing opportunity.
        if (controlOutput.TryPeek(out var control) && (!sentControlLast || !kcp.HasPacedData(now)))
        {
            if (!SendDatagram(control, control.Length))
                return false;
            controlOutput.Dequeue();
            sentControlLast = true;
            return true;
        }
        if (!kcp.TrySendPacedData(now, SendDatagram))
            return false;
        sentControlLast = false;
        return true;

        bool SendDatagram(byte[] buffer, int length)
        {
            var header = identity with { Sequence = sent + 1 };
            if (!send(PullUdpWire.Encode(header, buffer.AsSpan(0, length), sendKey)))
                return false;
            sent = header.Sequence;
            return true;
        }
    }

    private void QueueControlDatagram(byte[] buffer, int length)
    {
        // Only ACKs and window updates enter this bounded queue. The KCP send
        // buffer owns PUSH until the socket accepts it, so no stale copy survives an ACK.
        if (controlOutput.Count < MaximumQueuedControlDatagrams)
            controlOutput.Enqueue(buffer.AsSpan(0, length).ToArray());
    }

    private void RequireFrame(byte[] frame)
    {
        if (frame.Length is <= 44 or > MaximumFrameBytes ||
            new Guid(frame.AsSpan(0, 16), bigEndian: true) != identity.Transfer)
            throw new CryptographicException("Кадр UDP не относится к передаче BlockPost.");
    }

    private static bool ValidSegments(ReadOnlySpan<byte> payload)
    {
        while (!payload.IsEmpty)
        {
            if (payload.Length < Kcp.OVERHEAD ||
                BinaryPrimitives.ReadUInt32LittleEndian(payload) != PullUdpWire.Conversation)
                return false;
            byte command = payload[4];
            byte fragment = payload[5];
            uint length = BinaryPrimitives.ReadUInt32LittleEndian(payload[20..]);
            if (length > payload.Length - Kcp.OVERHEAD ||
                (command == Kcp.CMD_PUSH
                    ? length is 0 or > MaximumSegmentData || fragment >= MaximumFragments
                    : command is not (Kcp.CMD_ACK or Kcp.CMD_WASK or Kcp.CMD_WINS) || fragment != 0 || length != 0))
                return false;
            payload = payload[(Kcp.OVERHEAD + (int)length)..];
        }
        return true;
    }
}

internal sealed class PullUdpPacer(double datagramsPerSecond, double capacity)
{
    public const int PollMilliseconds = 10;
    private const int DataDatagramsPerSecond = 120;
    private readonly double maximumCredit = capacity;
    private double credit = capacity;
    private long lastRefill = Stopwatch.GetTimestamp();

    // Дробный кредит сохраняет средний темп при опросе раз в 10 мс.
    // Короткий запас позволяет отправить до двух датаграмм за такт
    // при 120 датаграммах/с и не накапливает большие пачки во время пауз.
    public PullUdpPacer() : this(DataDatagramsPerSecond, 1 + DataDatagramsPerSecond * PollMilliseconds / 1000.0) { }

    public bool TryTake()
    {
        long now = Stopwatch.GetTimestamp();
        credit = Math.Min(maximumCredit, credit + Stopwatch.GetElapsedTime(lastRefill, now).TotalSeconds * datagramsPerSecond);
        lastRefill = now;
        if (credit < 1)
            return false;
        credit--;
        return true;
    }
}
