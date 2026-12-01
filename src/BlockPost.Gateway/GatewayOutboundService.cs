using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BlockPost;
using BlockPost.Exchange;
using BlockPost.Security;

internal sealed class GatewayOutboundService(GatewayOutboundSettings settings, string stateDirectory,
    IExchangeKeyStore keys, LearningStore learning, TunnelProtocol protocol, long maximumLifetimeSeconds,
    int maxHandshakeBytes, int maximumConcurrentTunnels, TimeSpan timeout, string? quicHelper,
    Func<GatewayOutboundRoute, GatewayIntroductionClient.PeerKeys, CancellationToken,
        Task<GatewayIntroductionClient.PeerKeys>>? verifyPeerKeys = null,
    Func<CancellationToken, CancellationTokenSource?>? enterOutgoing = null)
{
    private const int MaximumLearnedPeerBytes = 32768;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;
    private const UnixFileMode NonOwnerAccess = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    private static readonly byte[] Accepted = "HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray();
    private static readonly byte[] BadRequest = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] Forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] BadGateway = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] Unavailable = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();

    private sealed record PeerBinding(string Authority, string Route, string? Quic, string? Wss, string? Tcp,
        string IntroductionFile);

    private sealed record LearnedPeer(PeerBinding Binding, GatewayIntroductionClient.PeerKeys Keys);

    public async Task RunAsync(CancellationToken stopping)
    {
        using var learningGate = new SemaphoreSlim(1, 1);
        using var sessions = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        using var listener = new TcpListener(IPAddress.Loopback, settings.ListenPort);
        var owned = new HashSet<Task>();
        listener.Start(maximumConcurrentTunnels);
        try
        {
            while (!sessions.IsCancellationRequested)
            {
                TcpClient? local = await listener.AcceptTcpClientAsync(sessions.Token);
                try
                {
                    foreach (Task finished in owned.Where(task => task.IsCompleted).ToArray())
                    {
                        owned.Remove(finished);
                        await finished;
                    }
                    if (owned.Count < maximumConcurrentTunnels)
                    {
                        owned.Add(HandleAsync(local, learningGate, sessions.Token));
                        local = null;
                    }
                }
                finally { local?.Dispose(); }
            }
        }
        catch (OperationCanceledException) when (sessions.IsCancellationRequested) { }
        finally
        {
            listener.Stop();
            await sessions.CancelAsync();
            await Task.WhenAll(owned);
        }
    }

    private async Task HandleAsync(TcpClient local, SemaphoreSlim learningGate, CancellationToken stopping)
    {
        using (local)
        {
            NetworkStream stream = local.GetStream();
            string? authority;
            using (var readDeadline = CancellationTokenSource.CreateLinkedTokenSource(stopping))
            {
                readDeadline.CancelAfter(timeout);
                try { authority = await GatewayConnectRequest.ReadAuthorityAsync(stream, readDeadline.Token); }
                catch (InvalidDataException)
                {
                    await WriteErrorAsync(stream, BadRequest, stopping);
                    return;
                }
                catch (Exception error) when (error is IOException or SocketException or OperationCanceledException) { return; }
            }

            if (authority is null)
                return;
            if (!settings.Routes.TryGetValue(authority, out var route))
            {
                await WriteErrorAsync(stream, Forbidden, stopping);
                return;
            }

            bool acknowledged = false;
            try
            {
                using var admission = enterOutgoing?.Invoke(stopping);
                if (enterOutgoing is not null && admission is null)
                {
                    await WriteErrorAsync(stream, Unavailable, stopping);
                    return;
                }
                var lifetime = admission?.Token ?? stopping;
                GatewayIntroductionClient.PeerKeys peer;
                using (var keyDeadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime))
                {
                    keyDeadline.CancelAfter(timeout);
                    peer = await ResolvePeerKeysAsync(route, learningGate, keyDeadline.Token);
                    if (verifyPeerKeys is not null)
                        peer = await verifyPeerKeys(route, peer, keyDeadline.Token);
                }
                var (signing, encryption) = GatewayOutboundSettings.DecodePeerKeys(peer);
                using WebSocket wire = await GatewayOutboundTransport.ConnectAsync(route.Quic, route.Wss, route.Tcp,
                    quicHelper, timeout, lifetime);
                using var handshake = new CancellationTokenSource(timeout);
                await GatewayOutboundHandshake.RunAsync(wire, local, protocol, keys, signing, encryption, route.Route,
                    maximumLifetimeSeconds, maxHandshakeBytes, ConfirmAsync, handshake.Token, lifetime);
            }
            catch (Exception error) when (error is IOException or InvalidDataException or SocketException or HttpRequestException or WebSocketException or
                AuthenticationException or CryptographicException or JsonException or UnauthorizedAccessException or
                FormatException or OperationCanceledException or TimeoutException or InvalidOperationException or NotSupportedException)
            {
                if (!acknowledged)
                    await WriteErrorAsync(stream, BadGateway, stopping);
            }

            Task ConfirmAsync(CancellationToken token)
            {
                // После начала ответа ошибка записи может означать, что клиент уже увидел 200.
                acknowledged = true;
                return stream.WriteAsync(Accepted.AsMemory(), token).AsTask();
            }
        }
    }

    private async Task<GatewayIntroductionClient.PeerKeys> ResolvePeerKeysAsync(GatewayOutboundRoute route,
        SemaphoreSlim learningGate, CancellationToken token)
    {
        if (route.IntroductionFile is not { } introductionFile)
            return new GatewayIntroductionClient.PeerKeys(route.SigningSpki!, route.EncryptionSpki!);

        var binding = new PeerBinding(route.Authority, route.Route, route.Quic?.AbsoluteUri, route.Wss?.AbsoluteUri,
            route.Tcp?.AbsoluteUri, introductionFile);
        string directory = Path.Combine(stateDirectory, "outbound");
        string file = Path.Combine(directory, Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(route.Authority))) + ".json");
        if (ReadLearnedPeer(directory, file, binding) is { } saved)
            return saved;

        await learningGate.WaitAsync(token);
        try
        {
            if (ReadLearnedPeer(directory, file, binding) is { } existing)
                return existing;
            var window = learning.ReadStatus();
            if (!window.IsActive)
                throw new InvalidDataException("Партнёр ещё не известен, а окно обучения закрыто.");

            var learned = await GatewayIntroductionClient.IntroduceAsync(introductionFile, keys,
                maximumLifetimeSeconds, timeout, token);
            token.ThrowIfCancellationRequested();
            if (learning.ReadStatus() != window)
                throw new InvalidDataException("Окно обучения изменилось во время знакомства.");

            _ = GatewayOutboundSettings.DecodePeerKeys(learned);
            CreatePrivateDirectory(directory);
            return WriteLearnedPeer(directory, file, new LearnedPeer(binding, learned));
        }
        finally { learningGate.Release(); }
    }

    private static GatewayIntroductionClient.PeerKeys? ReadLearnedPeer(string directory, string file, PeerBinding binding)
    {
        if (!DirectoryExists(directory))
            return null;
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        try
        {
            if ((File.GetAttributes(file) & excluded) != 0 ||
                !OperatingSystem.IsWindows() && (File.GetUnixFileMode(file) & NonOwnerAccess) != 0)
                throw new InvalidDataException("Изученные ключи должны храниться в закрытом обычном файле.");
        }
        catch (FileNotFoundException) { return null; }

        using var input = File.OpenRead(file);
        var bytes = new byte[MaximumLearnedPeerBytes + 1];
        int length = input.ReadAtLeast(bytes, bytes.Length, false);
        if (length is 0 or > MaximumLearnedPeerBytes)
            throw new InvalidDataException("Недопустимый размер записи изученного партнёра.");
        var saved = CompactJose.Deserialize<LearnedPeer>(bytes.AsSpan(0, length));
        if (saved.Binding != binding)
            throw new InvalidDataException("Изученные ключи относятся к другой настройке маршрута.");
        return saved.Keys;
    }

    private static GatewayIntroductionClient.PeerKeys WriteLearnedPeer(string directory, string file, LearnedPeer peer)
    {
        byte[] bytes = CompactJose.Serialize(peer);
        if (bytes.Length > MaximumLearnedPeerBytes)
            throw new InvalidDataException("Недопустимый размер записи изученного партнёра.");
        string temporary = file + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = PrivateFile;

        bool created = false;
        try
        {
            using (var output = new FileStream(temporary, options))
            {
                created = true;
                output.Write(bytes);
                output.Flush(flushToDisk: true);
            }
            // Два процесса могут завершить знакомство одновременно. Закрепляет ключи
            // только первый; второй читает уже опубликованный набор.
            try { File.Move(temporary, file, overwrite: false); }
            catch (IOException) when (File.Exists(file))
            {
                return ReadLearnedPeer(directory, file, peer.Binding) ?? throw new InvalidDataException("Пропала запись партнёра.");
            }
            created = false;
            return peer.Keys;
        }
        finally
        {
            if (created)
                File.Delete(temporary);
        }
    }

    private static bool DirectoryExists(string path)
    {
        const FileAttributes flags = FileAttributes.Directory | FileAttributes.ReparsePoint;
        try
        {
            if ((File.GetAttributes(path) & flags) != FileAttributes.Directory ||
                !OperatingSystem.IsWindows() && (File.GetUnixFileMode(path) & NonOwnerAccess) != 0)
                throw new InvalidDataException("Каталог изученных партнёров должен быть закрытым.");
            return true;
        }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException) { return false; }
    }

    private static void CreatePrivateDirectory(string path)
    {
        if (DirectoryExists(path))
            return;
        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(path);
        else
            Directory.CreateDirectory(path, PrivateDirectory);
        _ = DirectoryExists(path);
    }

    private static async Task WriteErrorAsync(NetworkStream stream, byte[] response, CancellationToken stopping)
    {
        if (stopping.IsCancellationRequested)
            return;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        deadline.CancelAfter(TimeSpan.FromSeconds(1));
        try { await stream.WriteAsync(response, deadline.Token); }
        catch (Exception error) when (error is IOException or SocketException or OperationCanceledException or ObjectDisposedException) { }
    }
}
