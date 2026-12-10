using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using BlockPost.Exchange;

internal sealed record GatewayDirectSettings(string CertificateFile, string PrivateKeyFile,
    string? TcpAddress = null, string? QuicAddress = null, string? QuicHelper = null, string? WssAddress = null,
    bool RequireCarrierClientCertificate = false)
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
        if (settings.TcpAddress is null && settings.QuicAddress is null && settings.WssAddress is null ||
            !Path.IsPathFullyQualified(settings.CertificateFile) || !Path.IsPathFullyQualified(settings.PrivateKeyFile) ||
            settings.QuicHelper is not null && !Path.IsPathFullyQualified(settings.QuicHelper))
            throw new InvalidDataException("Direct transport requires listeners, absolute TLS paths and a QUIC helper for UDP.");
        _ = ParseEndpoint(settings.TcpAddress);
        _ = ParseEndpoint(settings.QuicAddress);
        _ = ParseEndpoint(settings.WssAddress);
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
    public static async Task RunAsync(GatewayDirectSettings? settings, GatewayWindowsSettings? windows,
        string helper, string configurationSocket, string wssSocket, GatewaySecureInbound handler,
        int maximumHandshakes, TimeSpan timeout, TaskCompletionSource ready, CancellationToken stopping)
    {
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        var bridges = new List<(Socket Socket, string Path)>();
        var processes = new List<Process>();
        var loops = new List<Task>();
        using var capacity = new SemaphoreSlim(maximumHandshakes);
        try
        {
            if (settings is not null)
            {
                if (settings.TcpAddress is { } tcp)
                    await StartPrivateCarrierAsync("serve-tcp", tcp, settings);
                if (settings.QuicAddress is { } quic)
                    await StartPrivateCarrierAsync("serve-inner", quic, settings);
            }
            if (settings?.WssAddress is { } wss)
                await StartAsync("serve-wss", wss, wssSocket, settings.CertificateFile, settings.PrivateKeyFile,
                    settings.RequireCarrierClientCertificate);
            else if (windows is not null)
                await StartAsync("serve-wss", windows.WssAddress, wssSocket, windows.CertificateFile, windows.PrivateKeyFile,
                    requireCarrierClientCertificate: false);

            ready.TrySetResult();
            if (loops.Count == 0)
                return;
            var completed = await Task.WhenAny(loops);
            await completed;
            if (!stopping.IsCancellationRequested)
                throw new IOException("A transport listener stopped unexpectedly.");

            async Task StartPrivateCarrierAsync(string command, string address, GatewayDirectSettings direct)
            {
                string path = CreateBridgePath(configurationSocket);
                Socket socket;
                try { socket = Bind(new UnixDomainSocketEndPoint(path)); }
                catch { DeleteBridgePath(path); throw; }
                bridges.Add((socket, path));
                await StartAsync(command, address, path, direct.CertificateFile, direct.PrivateKeyFile,
                    direct.RequireCarrierClientCertificate);
                loops.Add(ServeAsync(socket, capacity, handler, timeout, lifetime.Token));
            }

            async Task StartAsync(string command, string address, string path, string certificate, string key,
                bool requireCarrierClientCertificate)
            {
                var start = new ProcessStartInfo(helper)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true
                };
                start.Environment["BLOCKPOST_REQUIRE_CARRIER_CLIENT_CERT"] = requireCarrierClientCertificate ? "1" : "0";
                foreach (string argument in new[] { command, address, path, certificate })
                    start.ArgumentList.Add(argument);
                var process = Process.Start(start) ?? throw new IOException("Could not start the transport helper.");
                processes.Add(process);
                using var startup = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
                startup.CancelAfter(timeout);
                byte[] keyBytes = await ReadProtectedKeyAsync(key, startup.Token);
                try
                {
                    await process.StandardInput.BaseStream.WriteAsync(keyBytes, startup.Token);
                    await process.StandardInput.BaseStream.FlushAsync(startup.Token);
                }
                finally { CryptographicOperations.ZeroMemory(keyBytes); }
                process.StandardInput.Close();
                byte[] status = new byte[1];
                await process.StandardOutput.BaseStream.ReadExactlyAsync(status, startup.Token).AsTask().WaitAsync(startup.Token);
                if (status[0] != 0)
                    throw new IOException($"The transport helper did not start: {command}.");
                loops.Add(process.WaitForExitAsync(lifetime.Token));
            }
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
            foreach (var bridge in bridges)
                bridge.Socket.Dispose();
            foreach (var process in processes)
            {
                try
                {
                    try { if (!process.HasExited) process.Kill(); }
                    catch (InvalidOperationException) when (process.HasExited) { }
                    // При остановке не заводим второй асинхронный обработчик Exited.
                    // На Unix отмена наблюдателя и повторная подписка могут разминуться с выходом помощника.
                    int milliseconds = (int)Math.Clamp(Math.Ceiling(timeout.TotalMilliseconds), 1, int.MaxValue);
                    if (!await Task.Run(() => process.WaitForExit(milliseconds)))
                        throw new IOException("Помощник транспорта не завершился после остановки шлюза.");
                }
                finally { process.Dispose(); }
            }
            try { await Task.WhenAll(loops); }
            catch (Exception error) when (error is OperationCanceledException or SocketException or ObjectDisposedException) { }
            foreach (var bridge in bridges)
                DeleteBridgePath(bridge.Path);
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

    private static async Task ServeAsync(Socket listener, SemaphoreSlim capacity,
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
                    // Помощник сообщает адрес уже проверенного транспортного соединения.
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
                    using var tunnel = WebSocket.CreateFromStream(stream, true, null, Timeout.InfiniteTimeSpan);
                    await handler.RunDirectAsync(tunnel, source, lifetime.Token);
                }
                catch (Exception error) when (error is IOException or SocketException or
                    WebSocketException or OperationCanceledException) { }
                finally { capacity.Release(); }
            }
        }
    }

    internal static string CreateBridgePath(string exchangeSocket)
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

    internal static void DeleteBridgePath(string socketPath)
    {
        File.Delete(socketPath);
        if (OperatingSystem.IsWindows())
            Directory.Delete(Path.GetDirectoryName(socketPath)!);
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

    internal static async Task<byte[]> ReadProtectedKeyAsync(string path, CancellationToken token)
    {
        var file = new FileInfo(path);
        const FileAttributes unsafeFile = FileAttributes.ReparsePoint | FileAttributes.Directory | FileAttributes.Device;
        if (!file.Exists || (file.Attributes & unsafeFile) != 0 ||
            !OperatingSystem.IsWindows() && File.GetUnixFileMode(path) is not
                (UnixFileMode.UserRead or (UnixFileMode.UserRead | UnixFileMode.UserWrite)))
            throw new IOException("Закрытый ключ транспорта должен быть обычным файлом с доступом владельца.");

        await using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        if (input.Length is <= 0 or > 256 * 1024)
            throw new IOException("Недопустимый размер закрытого ключа транспорта.");
        var key = new byte[checked((int)input.Length)];
        try
        {
            await input.ReadExactlyAsync(key, token);
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }
}
