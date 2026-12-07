using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using BlockPost;
using BlockPost.Exchange;

internal sealed class GatewayOutboundService(GatewayOutboundSettings settings, string stateDirectory,
    Func<X509Certificate2> localCertificate, LearningStore learning, GatewayPeerStore peers,
    BlacklistStore blacklist, int maximumConcurrentTunnels, TimeSpan timeout, string? quicHelper,
    Func<CancellationToken, CancellationTokenSource?>? enterOutgoing = null)
{
    private const int MaximumLearnedPeerBytes = 32768;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode NonOwnerAccess = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    private static readonly byte[] Accepted = "HTTP/1.1 200 Connection Established\r\n\r\n"u8.ToArray();
    private static readonly byte[] BadRequest = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] Forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] BadGateway = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();
    private static readonly byte[] Unavailable = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray();

    private sealed record PeerBinding(string Authority, string Route, string? Quic, string? Wss, string? Tcp,
        string IntroductionFile);

    private sealed record LegacyPeerKeys(string SigningSpki, string EncryptionSpki);
    private sealed record LearnedPeer(PeerBinding Binding, LegacyPeerKeys Keys);

    public async Task RunAsync(CancellationToken stopping)
    {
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
                        owned.Add(HandleAsync(local, sessions.Token));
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

    private async Task HandleAsync(TcpClient local, CancellationToken stopping)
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
                string binding = string.Join('|', route.Authority, route.Quic?.AbsoluteUri, route.Wss?.AbsoluteUri,
                    route.Tcp?.AbsoluteUri);
                string? pinned = peers.Find("outgoing", binding, route.Route);
                string? configured = route.SigningSpki ?? ReadPreviousSigningKey(route);
                if (configured is not null && pinned is not null && configured != pinned)
                    throw new AuthenticationException("Закреплённый ключ не совпадает с текущей настройкой маршрута.");
                string? expected = configured ?? pinned;
                LearningStatus? window = expected is null ? learning.ReadStatus() : null;
                if (window is { IsActive: false })
                    throw new AuthenticationException("Ключ партнёра неизвестен. Откройте окно самообучения.");
                if (expected is not null && IsBlocked(expected))
                    throw new AuthenticationException("Ключ партнёра отозван.");

                using WebSocket wire = await GatewayOutboundTransport.ConnectAsync(route.Quic, route.Wss, route.Tcp,
                    quicHelper, timeout, lifetime);
                using var certificate = localCertificate();
                using var handshake = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
                handshake.CancelAfter(timeout);
                await using var secure = await GatewayTlsChannel.ConnectAsync(wire, certificate, expected, handshake.Token);
                if (IsBlocked(secure.PeerSigningSpki))
                    throw new AuthenticationException("Ключ партнёра отозван.");
                await GatewaySecureTunnel.RequestRouteAsync(secure.Stream, route.Route, handshake.Token);
                if (window is not null && learning.ReadStatus() != window)
                    throw new AuthenticationException("Окно самообучения изменилось во время знакомства.");
                peers.Remember("outgoing", binding, route.Route, secure.PeerSigningSpki);
                await ConfirmAsync(handshake.Token);
                handshake.CancelAfter(Timeout.InfiniteTimeSpan);
                await GatewaySecureTunnel.RelayAsync(secure, local, lifetime);
            }
            catch (Exception error) when (GatewaySecureTunnel.IsConnectionFailure(error))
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

    private bool IsBlocked(string signingSpki) => blacklist.Contains("SHA256:" +
        Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(signingSpki))));

    private string? ReadPreviousSigningKey(GatewayOutboundRoute route)
    {
        if (route.IntroductionFile is not { } introductionFile)
            return null;
        var binding = new PeerBinding(route.Authority, route.Route, route.Quic?.AbsoluteUri, route.Wss?.AbsoluteUri,
            route.Tcp?.AbsoluteUri, Path.GetFullPath(introductionFile));
        string directory = Path.Combine(stateDirectory, "outbound");
        string path = Path.Combine(directory, Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(route.Authority))) + ".json");
        // Переносим прежнюю ECDSA-идентичность по тому же маршруту. Ключ шифрования старого профиля не используется.
        return ReadLearnedPeer(directory, path, binding)?.SigningSpki;
    }

    private static LegacyPeerKeys? ReadLearnedPeer(string directory, string file, PeerBinding binding)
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
        if (saved.Binding != binding || saved.Keys is null)
            throw new InvalidDataException("Прежний ключ относится к другой настройке маршрута.");
        GatewayOutboundSettings.ValidateSigningKey(saved.Keys.SigningSpki);
        return saved.Keys;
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
