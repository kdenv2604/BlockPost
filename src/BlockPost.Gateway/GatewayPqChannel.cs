using System.Buffers.Binary;
using System.Diagnostics;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using BlockPost.Security;
using HelperStream = GatewayOutboundTransport.QuicPipeStream;

internal sealed class GatewayPqChannel : IAsyncDisposable
{
    private const int RootIdentitySize = GatewayRotationProof.RootIdentitySize;
    private const int RootClaimsSize = RootIdentitySize + 2 * sizeof(ulong);
    private const int RootProofSize = GatewayRotationProof.Size;
    private readonly HelperStream _helper;
    private readonly CancellationTokenSource _lifetime;
    private readonly NetworkStream _bridge;
    private readonly Task _tunnel;
    private readonly Task _ciphertextToCarrier;
    private readonly string _socketPath;
    private readonly WebSocket _carrier;
    private bool _wssClosed;

    private GatewayPqChannel(HelperStream helper, CancellationTokenSource lifetime,
        NetworkStream bridge, Task tunnel, Task ciphertextToCarrier, string socketPath, WebSocket carrier, byte[] identity,
        GatewayRootClaims? root)
    {
        _helper = helper;
        _lifetime = lifetime;
        _bridge = bridge;
        _tunnel = tunnel;
        _ciphertextToCarrier = ciphertextToCarrier;
        _socketPath = socketPath;
        _carrier = carrier;
        PeerIdentity = Convert.ToBase64String(identity);
        PeerRoot = root;
    }

    public Stream Stream => _helper;
    public string PeerIdentity { get; }
    public GatewayRootClaims? PeerRoot { get; }
    public string PreferredPeerIdentity => PeerRoot?.Identity ?? PeerIdentity;
    public bool MatchesIdentity(string expected) => expected == PeerIdentity || expected == PeerRoot?.Identity;
    public ValueTask ShutdownWriteAsync() => _helper.CloseWriteAsync();
    public void Abort()
    {
        _carrier.Abort();
        _helper.Dispose();
    }

    public async Task CompleteAsync(TimeSpan timeout, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(timeout);
        // Закрытие stdin только ставит EOF в очередь помощника. Ждём, пока он запишет
        // последний TLS-блок и close_notify, а мост передаст их во внешний транспорт.
        await Task.WhenAll(_ciphertextToCarrier, _helper.WaitForSuccessfulExitAsync(deadline.Token))
            .WaitAsync(deadline.Token);
    }

    public async Task CloseWssAsync(TimeSpan timeout, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(timeout);
        // Вызывается после проверки внутреннего TLS close_notify и передачи всех его кадров.
        // Ответный Close читает уже запущенный мост, поэтому отдельное чтение из WebSocket не нужно.
        await _carrier.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, deadline.Token)
            .WaitAsync(deadline.Token);
        await _tunnel.WaitAsync(deadline.Token);
        if (_carrier.CloseStatus != WebSocketCloseStatus.NormalClosure)
            throw new IOException("Внешний WSS-канал не подтвердил штатное закрытие.");
        _wssClosed = true;
    }

    public static string DefaultHelper()
    {
        if (OperatingSystem.IsWindows())
            return Path.Combine(AppContext.BaseDirectory, "quic", "BlockPost.Quic.exe");
        string architecture = RuntimeInformation.ProcessArchitecture switch
        {
            Architecture.X64 => "x64",
            Architecture.X86 => "i386",
            Architecture.Arm64 => "arm64",
            _ => throw new PlatformNotSupportedException("Нет помощника Gateway для архитектуры процесса.")
        };
        string platform = OperatingSystem.IsFreeBSD() ? "freebsd" :
            OperatingSystem.IsMacOS() ? "macos" :
            OperatingSystem.IsLinux() ? "linux" :
            throw new PlatformNotSupportedException("Нет помощника Gateway для этой ОС.");
        return Path.Combine(AppContext.BaseDirectory, "quic", platform + "-" + architecture, "BlockPost.Quic");
    }

    public static async Task<byte[]> GeneratePrivateKeyAsync(string helper, CancellationToken token)
    {
        using var wire = StartHelper(helper, "identity-generate");
        await wire.CloseWriteAsync();
        byte[] key = await ReadFrameAsync(wire, GatewayPqIdentity.MaximumKeySize, token);
        try
        {
            await wire.WaitForSuccessfulExitAsync(token);
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    public static async Task<string> ReadPublicIdentityAsync(string helper, GatewayPqIdentity identity,
        CancellationToken token)
    {
        using var wire = StartHelper(helper, "identity-public");
        await identity.WriteToAsync(wire, token);
        await wire.CloseWriteAsync();
        byte[] key = await ReadPeerIdentityAsync(wire, token);
        await wire.WaitForSuccessfulExitAsync(token);
        return Convert.ToBase64String(key);
    }

    public static Task<string> ReadAdvertisedIdentityAsync(string helper, GatewayPqIdentity identity,
        CancellationToken token) => identity.RootProof.IsEmpty ? ReadPublicIdentityAsync(helper, identity, token) :
        Task.FromResult(Convert.ToBase64String(identity.RootProof.Span[..RootIdentitySize]));

    public static async Task<byte[]> GenerateRootAsync(string helper, CancellationToken token)
    {
        using var wire = StartHelper(helper, "root-generate");
        await wire.CloseWriteAsync();
        byte[] key = await ReadFrameAsync(wire, GatewayPqIdentity.MaximumKeySize, token);
        try
        {
            await wire.WaitForSuccessfulExitAsync(token);
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    public static async Task<byte[]> SignRootAsync(string helper, GatewayRotationRoot root,
        ReadOnlyMemory<byte> operationalIdentity, ulong serial, long notAfter, CancellationToken token)
    {
        GatewayPeerIdentity.Validate(operationalIdentity);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(notAfter);
        using var wire = StartHelper(helper, "root-sign");
        await WriteLengthAsync(wire, root.DerLength, token);
        await root.WriteToAsync(wire, token);
        await WriteLengthAsync(wire, operationalIdentity.Length, token);
        await wire.WriteAsync(operationalIdentity, token);
        var claims = new byte[2 * sizeof(ulong)];
        BinaryPrimitives.WriteUInt64BigEndian(claims, serial);
        BinaryPrimitives.WriteUInt64BigEndian(claims.AsSpan(sizeof(ulong)), (ulong)notAfter);
        await wire.WriteAsync(claims, token);
        await wire.CloseWriteAsync();
        byte[] proof = await ReadFrameAsync(wire, RootProofSize, token);
        if (proof.Length != RootProofSize)
            throw new AuthenticationException("Помощник вернул неполную привязку корневого ключа.");
        await wire.WaitForSuccessfulExitAsync(token);
        return proof;
    }

    public static async Task<GatewayPqChannel> AuthenticateAsync(WebSocket carrier, string helper,
        string exchangeSocket, GatewayPqIdentity identity, string? expectedIdentity, bool server,
        CancellationToken token)
    {
        string path = GatewayDirectService.CreateBridgePath(exchangeSocket);
        HelperStream? process = null;
        NetworkStream? bridge = null;
        var lifetime = new CancellationTokenSource();
        Task transport = Task.CompletedTask;
        try
        {
            Socket bridgeSocket;
            using (var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
            {
                listener.Bind(new UnixDomainSocketEndPoint(path));
                listener.Listen(1);
                process = StartHelper(helper, "auth-inner", server ? "server" : "client", path);
                await identity.WriteToAsync(process, token);
                await WriteLengthAsync(process, identity.RootProof.Length, token);
                await process.WriteAsync(identity.RootProof, token);
                // Сокет доступен только учётной записи службы. Через него идёт шифротекст.
                bridgeSocket = await listener.AcceptAsync(token);
                bridge = new NetworkStream(bridgeSocket, ownsSocket: true);
            }

            var cipher = new GatewayWebSocketStream(carrier);
            Task ciphertextToCarrier = bridge.CopyToAsync(cipher, lifetime.Token);
            transport = RelayCiphertextAsync(cipher, bridge, bridgeSocket, ciphertextToCarrier, lifetime);
            byte[] peer = await ReadPeerIdentityAsync(process, token);
            GatewayRootClaims? root = await ReadRootClaimsAsync(process, token);
            if (expectedIdentity is not null && expectedIdentity != Convert.ToBase64String(peer) &&
                expectedIdentity != root?.Identity)
                throw new AuthenticationException("Ключ шлюза не совпал с закреплённым.");
            return new GatewayPqChannel(process, lifetime, bridge, transport, ciphertextToCarrier, path, carrier, peer, root);
        }
        catch
        {
            await CloseAsync(process, lifetime, bridge, transport, path, carrier);
            throw;
        }
    }

    public ValueTask DisposeAsync() => CloseAsync(_helper, _lifetime, _bridge, _tunnel, _socketPath,
        _wssClosed ? null : _carrier);

    private static HelperStream StartHelper(string executable, params string[] arguments)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (string argument in arguments)
            start.ArgumentList.Add(argument);
        return new HelperStream(Process.Start(start) ?? throw new IOException("Не удалось запустить помощник Gateway."),
            requireCloseNotify: arguments[0] == "auth-inner");
    }

    private static async Task RelayCiphertextAsync(Stream carrier, NetworkStream bridge,
        Socket bridgeSocket, Task toCarrier, CancellationTokenSource lifetime)
    {
        Task toHelper = ReceiveCiphertextAsync(carrier, bridge, bridgeSocket, lifetime.Token);
        try { await await Task.WhenAny(toHelper, toCarrier); }
        catch
        {
            await lifetime.CancelAsync();
            await bridge.DisposeAsync();
        }
        await Task.WhenAll(toHelper, toCarrier);
    }

    private static async Task ReceiveCiphertextAsync(Stream carrier, NetworkStream bridge, Socket bridgeSocket,
        CancellationToken token)
    {
        try { await carrier.CopyToAsync(bridge, token); }
        catch (Exception error) when (error is IOException or WebSocketException or SocketException) { }
        finally
        {
            // Остановка внешней записи не должна уничтожить байты, уже переданные в Unix-сокет.
            // Внутренний TLS прочитает их и сам отличит подлинный close_notify от обрыва.
            try { bridgeSocket.Shutdown(SocketShutdown.Send); }
            catch (Exception error) when (error is SocketException or ObjectDisposedException) { }
        }
    }

    private static async Task<byte[]> ReadPeerIdentityAsync(Stream wire, CancellationToken token)
    {
        byte[] identity = await ReadFrameAsync(wire, GatewayPeerIdentity.MaximumSize, token);
        GatewayPeerIdentity.Validate(identity);
        return identity;
    }

    private static async Task<GatewayRootClaims?> ReadRootClaimsAsync(Stream wire, CancellationToken token)
    {
        var header = new byte[2];
        await wire.ReadExactlyAsync(header, token).AsTask().WaitAsync(token);
        int size = BinaryPrimitives.ReadUInt16BigEndian(header);
        if (size == 0)
            return null;
        if (size != RootClaimsSize)
            throw new AuthenticationException("Помощник вернул недопустимый размер удостоверения корня.");
        var claims = new byte[size];
        await wire.ReadExactlyAsync(claims, token).AsTask().WaitAsync(token);
        if (!claims.AsSpan().StartsWith("BPR1"u8))
            throw new AuthenticationException("Помощник вернул недопустимое удостоверение корня.");
        ulong serial = BinaryPrimitives.ReadUInt64BigEndian(claims.AsSpan(RootIdentitySize));
        long notAfter = BinaryPrimitives.ReadInt64BigEndian(claims.AsSpan(RootIdentitySize + sizeof(ulong)));
        return new GatewayRootClaims(Convert.ToBase64String(claims, 0, RootIdentitySize), serial, notAfter);
    }

    private static ValueTask WriteLengthAsync(Stream wire, int length, CancellationToken token)
    {
        var header = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(header, checked((ushort)length));
        return wire.WriteAsync(header, token);
    }

    private static async Task<byte[]> ReadFrameAsync(Stream wire, int maximumSize, CancellationToken token)
    {
        var header = new byte[3];
        // На Windows завершение чтения анонимного канала при отмене зависит от дочернего процесса.
        // Исключение из WaitAsync немедленно запускает закрытие процесса и его каналов.
        await wire.ReadExactlyAsync(header.AsMemory(0, 1), token).AsTask().WaitAsync(token);
        if (header[0] != 0)
            throw new AuthenticationException("Помощник не завершил операцию с постквантовым ключом.");
        await wire.ReadExactlyAsync(header.AsMemory(1), token).AsTask().WaitAsync(token);
        int size = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(1));
        if (size == 0 || size > maximumSize)
            throw new AuthenticationException("Помощник вернул недопустимый размер ключа.");
        var key = new byte[size];
        try
        {
            await wire.ReadExactlyAsync(key, token).AsTask().WaitAsync(token);
            return key;
        }
        catch
        {
            // Сначала закрываем stdin/stdout помощника, чтобы прерванное чтение уже не писало в буфер.
            wire.Dispose();
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    private static async ValueTask CloseAsync(HelperStream? helper, CancellationTokenSource lifetime,
        NetworkStream? bridge, Task transport, string path, WebSocket? carrier)
    {
        using (lifetime)
        {
            try
            {
                // После отказа WebSocket может остаться в чтении, которое одной отменой
                // не закрывается. Размыкаем транспорт до ожидания обоих мостов.
                carrier?.Abort();
                await lifetime.CancelAsync();
                helper?.Dispose();
                if (bridge is not null)
                    await bridge.DisposeAsync();
                await transport;
            }
            catch (Exception error) when (error is IOException or SocketException or WebSocketException or
                OperationCanceledException or ObjectDisposedException) { }
            finally { GatewayDirectService.DeleteBridgePath(path); }
        }
    }
}

internal sealed record GatewayRootClaims(string Identity, ulong Serial, long NotAfterUnixSeconds);
