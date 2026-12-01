using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace BlockPost.Exchange;

public sealed class PullUdpServer : IAsyncDisposable
{
    // UDP can attach only to an existing Pull lease. This is the absolute bound
    // supported by the admin settings, independent of the current setting or default.
    private const int MaximumPeerStates = TransferLimitStore.Maximum;
    private const int IdleAdmissionChecksPerTick = 4;
    private const long PeerIdleMilliseconds = 25_000;
    private const long RetiredMilliseconds = 10_000;
    private readonly Func<string, byte[]?> lookupSecret;
    private readonly Func<byte[], IPEndPoint, CancellationToken, Task<byte[]?>> dispatch;
    private readonly Func<string, bool>? isUdpAdmitted;
    private readonly Func<string, bool>? observeProgress;
    private readonly Socket socket;
    private readonly CancellationTokenSource stop = new();
    private readonly byte[] cookieKey = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] input = new byte[PullUdpWire.DatagramBytes + 1];
    private readonly List<Peer> peers = [];
    private readonly Dictionary<Guid, Peer> peersById = new();
    private readonly Dictionary<Guid, Task<byte[]?>> dispatched = new();
    private readonly Dictionary<Guid, (ulong Epoch, long Until)> retired = new();
    private readonly PullUdpPacer dataBudget = new();
    private readonly PullUdpPacer handshakeBudget = new(datagramsPerSecond: 120, capacity: 24);
    private readonly Task loop;
    private long nextPurge;
    private ulong outputCycle;
    private int roundRobin;
    private int disposed;

    public PullUdpServer(IPEndPoint bind, Func<string, byte[]?> lookupSecret,
        Func<byte[], IPEndPoint, CancellationToken, Task<byte[]?>> dispatch, Func<string, bool>? isUdpAdmitted = null,
        Func<string, bool>? observeProgress = null)
    {
        ArgumentNullException.ThrowIfNull(bind);
        ArgumentNullException.ThrowIfNull(lookupSecret);
        ArgumentNullException.ThrowIfNull(dispatch);
        this.lookupSecret = lookupSecret;
        this.dispatch = dispatch;
        this.isUdpAdmitted = isUdpAdmitted;
        this.observeProgress = observeProgress;
        socket = new Socket(bind.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            socket.Blocking = false;
            socket.ReceiveBufferSize = 256 * 1024;
            socket.SendBufferSize = 256 * 1024;
            socket.Bind(bind);
            LocalEndpoint = (IPEndPoint)socket.LocalEndPoint!;
            loop = Task.Run(RunAsync);
        }
        catch
        {
            socket.Dispose();
            stop.Dispose();
            CryptographicOperations.ZeroMemory(cookieKey);
            throw;
        }
    }

    public IPEndPoint LocalEndpoint { get; }
    public Task Completion => loop;

    private async Task RunAsync()
    {
        var token = stop.Token;
        try
        {
            while (!token.IsCancellationRequested)
            {
                long now = Environment.TickCount64;
                if (now >= nextPurge)
                {
                    foreach (var item in retired.Where(entry => entry.Value.Until <= now).ToArray())
                        retired.Remove(item.Key);
                    nextPurge = now + 1_000;
                }
                ReadPackets(now);
                now = Environment.TickCount64;
                foreach (var item in dispatched.Where(entry => entry.Value.IsCompleted).ToArray())
                    dispatched.Remove(item.Key);
                int idleChecks = IdleAdmissionChecksPerTick;
                for (int index = peers.Count - 1; index >= 0; index--)
                {
                    var peer = peers[index];
                    if (!Service(peer, now, token, ref idleChecks))
                        Retire(index);
                }
                Drain(now);
                await Task.Delay(PullUdpPacer.PollMilliseconds, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            stop.Cancel();
            socket.Dispose();
            foreach (var peer in peers)
                peer.Dispose();
            CryptographicOperations.ZeroMemory(cookieKey);
            await Task.WhenAll(dispatched.Values);
        }
    }

    private void ReadPackets(long now)
    {
        EndPoint source = LocalEndpoint.AddressFamily == AddressFamily.InterNetwork
            ? new IPEndPoint(IPAddress.Any, 0) : new IPEndPoint(IPAddress.IPv6Any, 0);
        for (int count = 0; count < 64 && socket.Poll(0, SelectMode.SelectRead); count++)
        {
            int length;
            try { length = socket.ReceiveFrom(input, ref source); }
            catch (SocketException error) when (error.SocketErrorCode is SocketError.MessageSize or
                                               SocketError.WouldBlock or SocketError.ConnectionReset)
            {
                continue;
            }
            if (source is not IPEndPoint endpoint || !PullUdpWire.TryReadHeader(input, length, out var header))
                continue;
            peersById.TryGetValue(header.Transfer, out var peer);
            if (header.Kind == PullUdpWire.Kind.Data)
            {
                if (peer is not null && peer.Epoch == header.Epoch && peer.Endpoint.Equals(endpoint) &&
                    PullUdpWire.Verify(input, length, peer.Keys.ToServer))
                {
                    int buffered = peer.Channel.BufferedReceiveSegments;
                    if (peer.Channel.Input(input, length, header.Sequence))
                    {
                        peer.LastReceived = now;
                        if (observeProgress is not null && peer.Channel.BufferedReceiveSegments > buffered)
                            peer.ProgressPending = true;
                    }
                }
            }
            else if (header.Kind is PullUdpWire.Kind.Hello or PullUdpWire.Kind.Open)
                AcceptHandshake(header, length, endpoint, peer, now);
        }
    }

    private void AcceptHandshake(PullUdpWire.Header header, int length, IPEndPoint endpoint, Peer? peer, long now)
    {
        if (peer is not null && (header.Epoch < peer.Epoch ||
            header.Epoch == peer.Epoch && (header.Kind == PullUdpWire.Kind.Hello || !peer.Endpoint.Equals(endpoint))) ||
            retired.TryGetValue(header.Transfer, out var tombstone) && header.Epoch <= tombstone.Epoch ||
            !handshakeBudget.TryTake())
            return;
        var cookie = input.AsSpan(PullUdpWire.HeaderBytes, PullUdpWire.CookieBytes);
        if (header.Kind == PullUdpWire.Kind.Open && !PullUdpWire.VerifyCookie(header, endpoint, cookieKey, cookie))
            return;

        // An authenticated path receives a stateless cookie of the same wire size.
        // KCP state and larger responses are permitted only after its echo from the same IP and port.
        var secret = ReadSecret(header.TransferId);
        if (secret is null)
            return;
        PullUdpKeys? keys = null;
        try
        {
            keys = new PullUdpKeys(header.Transfer, secret);
            if (!PullUdpWire.Verify(input, length, keys.ToServer))
                return;
            if (header.Kind == PullUdpWire.Kind.Hello)
            {
                byte[] challenge = PullUdpWire.CreateCookie(header, endpoint, cookieKey);
                Send(PullUdpWire.Encode(header with { Kind = PullUdpWire.Kind.Challenge }, challenge, keys.ToClient), endpoint);
                return;
            }
            if (peer is null)
            {
                if (!TryMakeRoom())
                    return;
                peer = new Peer(header.Transfer, header.Epoch, endpoint, keys, now);
                keys = null;
                retired.Remove(header.Transfer);
                peers.Add(peer);
                peersById.Add(header.Transfer, peer);
            }
            else if (header.Epoch > peer.Epoch)
            {
                peer.Replace(header.Epoch, endpoint, keys, now);
                keys = null;
            }
            Send(PullUdpWire.Encode(header with { Kind = PullUdpWire.Kind.Ready }, cookie, peer.Keys.ToClient), endpoint);
        }
        finally
        {
            keys?.Dispose();
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private bool Service(Peer peer, long now, CancellationToken token, ref int idleChecks)
    {
        if (now - peer.LastReceived >= PeerIdleMilliseconds || peer.Channel.IsDead)
            return false;
        bool receivedAcknowledgment = peer.Channel.Update();
        if (observeProgress is not null && receivedAcknowledgment)
            peer.ProgressPending = true;
        // Idle retirement is housekeeping. Limit its storage lookups per tick so a
        // larger configured transfer count cannot hold up authenticated active paths.
        if (idleChecks > 0 && now >= peer.NextAdmission)
        {
            idleChecks--;
            if (!Admitted(peer, peer.ProgressPending ? observeProgress : null))
                return false;
            peer.ProgressPending = false;
            peer.NextAdmission = now + 250;
        }
        try
        {
            if (peer.Pending is { IsCompleted: true } finished)
            {
                peer.Pending = null;
                if (peer.PendingEpoch == peer.Epoch)
                {
                    var reply = finished.GetAwaiter().GetResult();
                    if (reply is null || !Admitted(peer))
                        return false;
                    peer.Channel.Send(reply);
                }
            }
            if (peer.Pending is null && dispatched.Count < MaximumPeerStates && !dispatched.ContainsKey(peer.Id) &&
                peer.Channel.CanSend &&
                peer.Channel.Receive() is { } frame)
            {
                if (!Admitted(peer))
                    return false;
                peer.PendingEpoch = peer.Epoch;
                IPEndPoint endpoint = peer.Endpoint;
                // A new epoch replaces the network state, while this task keeps ownership
                // of dispatch for the transfer until it has completed.
                peer.Pending = Task.Run(() => DispatchAsync(frame, endpoint, token));
                dispatched.Add(peer.Id, peer.Pending);
            }
            return true;
        }
        catch (Exception error) when (error is CryptographicException or IOException)
        {
            return false;
        }
    }

    private async Task<byte[]?> DispatchAsync(byte[] frame, IPEndPoint endpoint, CancellationToken token)
    {
        try { return await dispatch(frame, endpoint, token); }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { return null; }
        catch (Exception error) when (error is not OutOfMemoryException)
        {
            Trace.TraceWarning("BlockPost UDP dispatch failed ({0}).", error.GetType().Name);
            return null;
        }
    }

    private bool Admitted(Peer peer, Func<string, bool>? check = null)
    {
        check ??= isUdpAdmitted;
        if (check is not null)
        {
            try { return check(peer.TransferId); }
            catch (Exception error) when (error is not OutOfMemoryException) { return false; }
        }
        var secret = ReadSecret(peer.TransferId);
        if (secret is null)
            return false;
        CryptographicOperations.ZeroMemory(secret);
        return true;
    }

    private byte[]? ReadSecret(string transferId)
    {
        byte[]? secret;
        try { secret = lookupSecret(transferId); }
        catch (Exception error) when (error is not OutOfMemoryException) { return null; }
        if (secret is { Length: 32 })
            return secret;
        if (secret is not null)
            CryptographicOperations.ZeroMemory(secret);
        return null;
    }

    private bool TryMakeRoom()
    {
        if (peers.Count < MaximumPeerStates)
            return true;
        // A different valid Pull lease can reach this bound while UDP still holds
        // a retired path. Reclaim that path before refusing the active lease.
        long now = Environment.TickCount64;
        for (int index = peers.Count - 1; index >= 0; index--)
        {
            var peer = peers[index];
            if (now - peer.LastReceived < PeerIdleMilliseconds && !peer.Channel.IsDead && Admitted(peer))
                continue;
            Retire(index);
            return true;
        }
        return false;
    }

    private void Retire(int index)
    {
        var peer = peers[index];
        peers.RemoveAt(index);
        peersById.Remove(peer.Id);
        // Keep the epoch while any previously issued path cookie could still be valid.
        // Live state and the global authenticated Open pace bound the number of
        // retained IDs even during rapid turnover. There is no separate peer quota here.
        retired[peer.Id] = (peer.Epoch, Environment.TickCount64 + RetiredMilliseconds);
        peer.Dispose();
    }

    private void Drain(long now)
    {
        ulong cycle = ++outputCycle;
        int idle = 0;
        while (idle < peers.Count)
        {
            int index = roundRobin % peers.Count;
            var peer = peers[index];
            roundRobin = index + 1;
            if (!peer.Channel.HasOutput)
            {
                idle++;
                continue;
            }
            if (!dataBudget.TryTake())
                return;
            if (peer.LastOutputAdmission != cycle)
            {
                if (!Admitted(peer))
                {
                    Retire(index);
                    roundRobin = index;
                    idle = 0;
                    continue;
                }
                peer.LastOutputAdmission = cycle;
                // Отправка ACK сама по себе подтверждает только допуск. Не откладываем
                // уже назначенное продление срока после новых принятых сегментов.
                if (!peer.ProgressPending)
                    peer.NextAdmission = now + 250;
            }
            if (!peer.Channel.TrySendOutput(datagram => Send(datagram, peer.Endpoint)))
            {
                idle++;
                continue;
            }
            idle = 0;
        }
    }

    private bool Send(byte[] datagram, IPEndPoint endpoint)
    {
        try { return socket.SendTo(datagram, endpoint) == datagram.Length; }
        catch (SocketException error) when (error.SocketErrorCode is SocketError.WouldBlock or SocketError.NoBufferSpaceAvailable)
        {
            return false;
        }
        catch (SocketException)
        {
            // No handoff occurred. Drain still gives the other peers their turn.
            return false;
        }
    }

    public async ValueTask DisposeAsync()
    {
        bool owner = Interlocked.Exchange(ref disposed, 1) == 0;
        if (owner)
            stop.Cancel();
        try { await loop; }
        finally
        {
            if (owner)
                stop.Dispose();
        }
    }

    private sealed class Peer : IDisposable
    {
        public Peer(Guid id, ulong epoch, IPEndPoint endpoint, PullUdpKeys keys, long now)
        {
            Id = id;
            TransferId = id.ToString("N");
            Epoch = epoch;
            Endpoint = endpoint;
            Keys = keys;
            Channel = new PullUdpChannel(id, epoch, keys.ToClient);
            LastReceived = now;
        }

        public Guid Id { get; }
        public string TransferId { get; }
        public ulong Epoch { get; private set; }
        public IPEndPoint Endpoint { get; private set; }
        public PullUdpKeys Keys { get; private set; }
        public PullUdpChannel Channel { get; private set; }
        public long LastReceived { get; set; }
        public long NextAdmission { get; set; }
        public bool ProgressPending { get; set; }
        public ulong LastOutputAdmission { get; set; }
        public ulong PendingEpoch { get; set; }
        public Task<byte[]?>? Pending { get; set; }

        public void Replace(ulong epoch, IPEndPoint endpoint, PullUdpKeys keys, long now)
        {
            var next = new PullUdpChannel(Id, epoch, keys.ToClient);
            Keys.Dispose();
            Epoch = epoch;
            Endpoint = endpoint;
            Keys = keys;
            Channel = next;
            LastReceived = now;
            NextAdmission = 0;
            ProgressPending = false;
        }

        public void Dispose() => Keys.Dispose();
    }
}
