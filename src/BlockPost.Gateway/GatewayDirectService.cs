using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using BlockPost.Exchange;

internal sealed record GatewayDirectSettings(string CertificateFile, string PrivateKeyFile,
    string? TcpAddress = null, string? QuicAddress = null, string? QuicHelper = null)
{
    public static GatewayDirectSettings Load(string path)
    {
        using var input = File.OpenRead(path);
        if (input.Length is 0 or > 8192)
            throw new InvalidDataException("Invalid direct transport configuration size.");
        byte[] buffer = new byte[8193];
        int length = input.ReadAtLeast(buffer, buffer.Length, false);
        if (length > 8192)
            throw new InvalidDataException("Invalid direct transport configuration size.");
        var settings = CompactJose.Deserialize<GatewayDirectSettings>(buffer.AsSpan(0, length));
        if (settings.TcpAddress is null && settings.QuicAddress is null ||
            !Path.IsPathFullyQualified(settings.CertificateFile) || !Path.IsPathFullyQualified(settings.PrivateKeyFile) ||
            settings.QuicAddress is not null && (settings.QuicHelper is null || !Path.IsPathFullyQualified(settings.QuicHelper)))
            throw new InvalidDataException("Direct transport requires listeners, absolute TLS paths and a QUIC helper for UDP.");
        _ = ParseEndpoint(settings.TcpAddress);
        _ = ParseEndpoint(settings.QuicAddress);
        return settings;
    }

    public static IPEndPoint? ParseEndpoint(string? address)
    {
        if (address is null)
            return null;
        if (!IPEndPoint.TryParse(address, out var endpoint) || endpoint.Port == 0)
            throw new InvalidDataException("Direct transport listen addresses must specify an IP and a nonzero port.");
        return endpoint;
    }
}

internal static class GatewayDirectService
{
    private static readonly SslApplicationProtocol Alpn = new("blockpost-inner-stream/1");

    public static async Task RunAsync(GatewayDirectSettings settings, string exchangeSocket, GatewaySecureInbound handler,
        int maximumHandshakes, TimeSpan timeout, TaskCompletionSource ready, CancellationToken stopping)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        Socket? tcp = null;
        Socket? bridge = null;
        Process? quic = null;
        string? bridgePath = null;
        X509Certificate2? leaf = null;
        var chain = new X509Certificate2Collection();
        var loops = new List<Task>();
        using var capacity = new SemaphoreSlim(maximumHandshakes);
        try
        {
            RequireProtectedKey(settings.PrivateKeyFile);
            var tcpAddress = GatewayDirectSettings.ParseEndpoint(settings.TcpAddress);
            if (tcpAddress is not null)
            {
                leaf = GatewayTlsCertificate.PrepareForTls(X509Certificate2.CreateFromPemFile(settings.CertificateFile, settings.PrivateKeyFile));
                GatewayTlsCertificate.RequireEcdsa(leaf);
                chain.ImportFromPemFile(settings.CertificateFile);
                foreach (var certificate in chain)
                    GatewayTlsCertificate.RequireEcdsa(certificate);
                foreach (var duplicate in chain.Cast<X509Certificate2>().Where(cert => cert.Equals(leaf)).ToArray())
                {
                    chain.Remove(duplicate);
                    duplicate.Dispose();
                }
                var serverTls = new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = SslStreamCertificateContext.Create(leaf, chain, offline: true),
                    EnabledSslProtocols = SslProtocols.Tls13,
                    AllowTlsResume = false,
                    ApplicationProtocols = [Alpn]
                };
                tcp = Bind(tcpAddress);
                loops.Add(ServeAsync(tcp, serverTls, capacity, handler, timeout, lifetime.Token));
            }

            var quicAddress = GatewayDirectSettings.ParseEndpoint(settings.QuicAddress);
            if (quicAddress is not null)
            {
                bridgePath = CreateBridgePath(exchangeSocket);
                bridge = Bind(new UnixDomainSocketEndPoint(bridgePath));
                var start = new ProcessStartInfo(settings.QuicHelper!)
                {
                    UseShellExecute = false,
                    RedirectStandardOutput = true
                };
                foreach (string argument in new[] { "serve-inner", quicAddress.ToString(), bridgePath, settings.CertificateFile, settings.PrivateKeyFile })
                    start.ArgumentList.Add(argument);
                quic = Process.Start(start) ?? throw new IOException("Could not start the QUIC helper.");
                using var startup = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                startup.CancelAfter(timeout);
                byte[] status = new byte[1];
                await quic.StandardOutput.BaseStream.ReadExactlyAsync(status, startup.Token);
                if (status[0] != 0)
                    throw new IOException("The QUIC helper did not start listening.");
                loops.Add(ServeAsync(bridge, null, capacity, handler, timeout, lifetime.Token));
                loops.Add(quic.WaitForExitAsync(lifetime.Token));
            }

            ready.TrySetResult();
            var completed = await Task.WhenAny(loops);
            await completed;
            if (!stopping.IsCancellationRequested)
                throw new IOException("A direct transport listener stopped unexpectedly.");
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested)
        {
            ready.TrySetCanceled(stopping);
        }
        catch (Exception error)
        {
            ready.TrySetException(error);
            throw;
        }
        finally
        {
            await lifetime.CancelAsync();
            tcp?.Dispose();
            bridge?.Dispose();
            if (quic is not null)
            {
                try { if (!quic.HasExited) quic.Kill(); }
                catch (InvalidOperationException) when (quic.HasExited) { }
                await quic.WaitForExitAsync();
                quic.Dispose();
            }
            try { await Task.WhenAll(loops); }
            catch (Exception error) when (error is OperationCanceledException or SocketException or ObjectDisposedException) { }
            if (bridgePath is not null)
            {
                File.Delete(bridgePath);
                if (OperatingSystem.IsWindows())
                    Directory.Delete(Path.GetDirectoryName(bridgePath)!);
            }
            leaf?.Dispose();
            foreach (var certificate in chain)
                certificate.Dispose();
        }
    }

    private static Socket Bind(EndPoint address)
    {
        var socket = new Socket(address.AddressFamily, SocketType.Stream,
            address is UnixDomainSocketEndPoint ? ProtocolType.Unspecified : ProtocolType.Tcp);
        try
        {
            socket.Bind(address);
            socket.Listen(64);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static async Task ServeAsync(Socket listener, SslServerAuthenticationOptions? tls, SemaphoreSlim capacity,
        GatewaySecureInbound handler, TimeSpan timeout, CancellationToken stopping)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        var active = new HashSet<Task>();
        try
        {
            while (!stopping.IsCancellationRequested)
            {
                var socket = await listener.AcceptAsync(stopping);
                active.RemoveWhere(task => task.IsCompletedSuccessfully);
                if (active.FirstOrDefault(task => task.IsFaulted) is { } failed)
                {
                    socket.Dispose();
                    await failed;
                }
                if (!capacity.Wait(0))
                    socket.Dispose();
                else
                    active.Add(HandleAsync(socket));
            }
        }
        catch (OperationCanceledException) when (stopping.IsCancellationRequested) { }
        finally
        {
            await lifetime.CancelAsync();
            await Task.WhenAll(active);
        }

        async Task HandleAsync(Socket socket)
        {
            using (socket)
            using (var stream = new NetworkStream(socket, ownsSocket: false))
            {
                try
                {
                    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                    deadline.CancelAfter(timeout);
                    if (tls is null)
                    {
                        // Помощник сообщает адрес подтверждённого QUIC-соединения через закрытый Unix-сокет.
                        // Удалённая сторона передаёт только поток после этого служебного заголовка.
                        byte[] header = new byte[21];
                        await stream.ReadExactlyAsync(header, deadline.Token);
                        if (!header.AsSpan(0, 4).SequenceEqual("BPI1"u8))
                            return;
                        var source = header[4] switch
                        {
                            4 when header.AsSpan(9).IndexOfAnyExcept((byte)0) < 0 => new IPAddress(header.AsSpan(5, 4)),
                            6 => new IPAddress(header.AsSpan(5, 16)),
                            _ => null
                        };
                        if (source is null)
                            return;
                        using var channel = WebSocket.CreateFromStream(stream, true, null, Timeout.InfiniteTimeSpan);
                        await handler.RunDirectAsync(channel, source, lifetime.Token);
                        return;
                    }
                    using var encrypted = new SslStream(stream);
                    await encrypted.AuthenticateAsServerAsync(tls, deadline.Token);
                    if (encrypted.NegotiatedApplicationProtocol != Alpn)
                        return;
                    using var tunnel = WebSocket.CreateFromStream(encrypted, true, null, Timeout.InfiniteTimeSpan);
                    await handler.RunDirectAsync(tunnel, (socket.RemoteEndPoint as IPEndPoint)?.Address, lifetime.Token);
                }
                catch (Exception error) when (error is IOException or SocketException or AuthenticationException or
                    WebSocketException or OperationCanceledException) { }
                finally { capacity.Release(); }
            }
        }
    }

    private static string CreateBridgePath(string exchangeSocket)
    {
        string parent = Path.GetDirectoryName(exchangeSocket)!;
        if (OperatingSystem.IsWindows())
            return ReserveWindowsBridge(parent);
        const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        string directory = Path.Combine(parent, "quic");
        var created = Directory.CreateDirectory(directory, ownerOnly);
        if (created.Attributes.HasFlag(FileAttributes.ReparsePoint) || File.GetUnixFileMode(directory) != ownerOnly)
            throw new IOException("The QUIC bridge directory must only be accessible to its owner.");
        return Path.Combine(directory, Guid.NewGuid().ToString("N")[..8] + ".sock");
    }

    [SupportedOSPlatform("windows")]
    private static string ReserveWindowsBridge(string parent)
    {
        if ((File.GetAttributes(parent) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
            throw new IOException("The QUIC bridge requires a physical parent directory.");

        using var identity = WindowsIdentity.GetCurrent();
        var owner = identity.User ?? throw new InvalidOperationException("The Gateway service needs a local user SID.");
        var access = new DirectorySecurity();
        access.SetOwner(owner);
        access.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        access.AddAccessRule(new FileSystemAccessRule(owner, FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));

        // A separate directory gives the inherited socket ACL to this service identity alone.
        var directory = new DirectoryInfo(Path.Combine(parent, "q-" + Guid.NewGuid().ToString("N")[..12]));
        directory.Create(access);
        return Path.Combine(directory.FullName, "bridge.sock");
    }

    private static void RequireProtectedKey(string path)
    {
        var file = new FileInfo(path);
        if (!file.Exists || file.Attributes.HasFlag(FileAttributes.ReparsePoint) ||
            !OperatingSystem.IsWindows() && File.GetUnixFileMode(path) is not
                (UnixFileMode.UserRead or (UnixFileMode.UserRead | UnixFileMode.UserWrite)))
            throw new IOException("The direct TLS private key must be a regular owner-only file.");
    }
}
