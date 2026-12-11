using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;

internal static class GatewayOutboundTransport
{
    private const string WssSubProtocol = "blockpost-inner-stream-v3";
    public static async Task<OutboundCarrier> ConnectAsync(Uri? quic, Uri? wss, Uri? tcp, string? quicHelper,
        TimeSpan perTransportTimeout, CancellationToken stopping, GatewayCarrierClientIdentity? clientIdentity = null)
    {
        RequireEndpoint(quic, "quic", "");
        RequireEndpoint(wss, "wss", "/blockpost/v1/tunnel");
        RequireEndpoint(tcp, "tls", "");
        if (quic is null && wss is null && tcp is null)
            throw new ArgumentException("At least one outbound transport endpoint is required.");
        if (quicHelper is not null && !Path.IsPathFullyQualified(quicHelper))
            throw new ArgumentException("The transport helper path must be absolute.", nameof(quicHelper));
        if (perTransportTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(perTransportTimeout));

        Exception? lastFailure = null;
        foreach (var endpoint in new[] { quic, wss, tcp })
        {
            if (endpoint is null)
                continue;

            stopping.ThrowIfCancellationRequested();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stopping);
            timeout.CancelAfter(perTransportTimeout);
            try
            {
                var connection = await ConnectOneAsync(endpoint, quicHelper, clientIdentity, timeout.Token);
                if (!timeout.IsCancellationRequested)
                    return connection;
                connection.Dispose();
                timeout.Token.ThrowIfCancellationRequested();
            }
            catch (TransportUnavailableException error)
            {
                stopping.ThrowIfCancellationRequested();
                lastFailure = error;
            }
            catch (OperationCanceledException error) when (timeout.IsCancellationRequested && !stopping.IsCancellationRequested)
            {
                lastFailure = new TimeoutException($"Connecting over {endpoint.Scheme} timed out.", error);
            }
        }

        stopping.ThrowIfCancellationRequested();
        throw new IOException("No configured outbound transport is reachable.", lastFailure);
    }

    private static async Task<OutboundCarrier> ConnectOneAsync(Uri endpoint, string? quicHelper,
        GatewayCarrierClientIdentity? clientIdentity, CancellationToken token)
    {
        string command = endpoint.Scheme switch
        {
            "quic" => "dial-inner",
            "wss" => "dial-wss",
            "tls" => "dial-tcp",
            _ => throw new InvalidOperationException("Unknown outbound transport.")
        };
        var stream = await OpenCarrierAsync(endpoint, quicHelper, command, clientIdentity, token);
        try
        {
            bool isWss = endpoint.Scheme == "wss";
            var socket = isWss
                ? await UpgradeWebSocketAsync(endpoint, stream, token)
                : CreateStreamWebSocket(stream);
            return new OutboundCarrier(socket, stream, isWss);
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    private static async Task<QuicPipeStream> OpenCarrierAsync(Uri endpoint, string? helper, string command,
        GatewayCarrierClientIdentity? clientIdentity, CancellationToken token)
    {
        if (helper is null)
            throw new TransportUnavailableException("No transport helper is installed.");

        var start = new ProcessStartInfo(helper)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add(command);
        start.ArgumentList.Add(Authority(endpoint));
        start.ArgumentList.Add(endpoint.IdnHost);
        if (clientIdentity is not null)
            start.ArgumentList.Add(clientIdentity.CertificateFile);
        Process process;
        try
        {
            process = Process.Start(start) ?? throw new IOException("Could not start the transport helper.");
        }
        catch (Win32Exception error) when (error.NativeErrorCode is 2 or 3)
        {
            throw new TransportUnavailableException("The transport helper could not be found.", error);
        }

        QuicPipeStream? stream = null;
        try
        {
            stream = new QuicPipeStream(process);
            if (clientIdentity is not null)
            {
                // Сначала передаём закрытый ключ по stdin. Тот же pipe после кадра
                // переносит только данные внешнего зашифрованного соединения.
                byte[] key = await GatewayDirectService.ReadProtectedKeyAsync(clientIdentity.PrivateKeyFile, token);
                try
                {
                    var length = new byte[sizeof(uint)];
                    BinaryPrimitives.WriteUInt32BigEndian(length, (uint)key.Length);
                    await stream.WriteAsync(length, token);
                    await stream.WriteAsync(key, token);
                    await stream.FlushAsync(token);
                }
                finally { CryptographicOperations.ZeroMemory(key); }
            }
            var status = new byte[1];
            // Anonymous subprocess pipes may leave an OS read pending when cancellation is requested.
            // Waiting with the token lets cleanup kill the helper and close both pipes on timeout.
            int count = await stream.ReadAsync(status.AsMemory(), token).AsTask().WaitAsync(token);
            if (count != 1)
                throw new InvalidDataException("The transport helper ended before reporting its status.");
            return status[0] switch
            {
                0 => stream,
                1 => throw new TransportUnavailableException($"The {endpoint.Scheme} peer is unavailable."),
                2 => throw new AuthenticationException($"The transport helper rejected the authenticated {endpoint.Scheme} connection."),
                _ => throw new InvalidDataException("The transport helper returned an invalid status.")
            };
        }
        catch
        {
            if (stream is not null)
                stream.Dispose();
            else
            {
                try { StopHelper(process); }
                finally { process.Dispose(); }
            }
            throw;
        }
    }

    private static async Task<WebSocket> UpgradeWebSocketAsync(Uri endpoint, Stream stream, CancellationToken token)
    {
        int streamClaimed = 0;
        // TLS уже проверен помощником. Схема ws оставляет .NET только HTTP Upgrade
        // и кадрирование WebSocket поверх единственного защищённого потока.
        var upgrade = new UriBuilder(endpoint) { Scheme = "ws", Port = endpoint.Port }.Uri;
        using var invoker = new HttpMessageInvoker(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectCallback = (request, cancellation) =>
            {
                cancellation.ThrowIfCancellationRequested();
                string host = request.DnsEndPoint.Host;
                bool sameHost = string.Equals(host, endpoint.IdnHost, StringComparison.OrdinalIgnoreCase) ||
                    endpoint.HostNameType == UriHostNameType.IPv6 &&
                    string.Equals(host, endpoint.Host, StringComparison.OrdinalIgnoreCase);
                if (!sameHost || request.DnsEndPoint.Port != endpoint.Port || Interlocked.Exchange(ref streamClaimed, 1) != 0)
                    throw new AuthenticationException("The WSS upgrade cannot change its authenticated connection.");
                // SocketsHttpHandler считает ConnectCallback владельцем выданного Stream
                // и закрывает его по завершении WebSocket. Процесс helper принадлежит
                // OutboundCarrier и должен жить до CompleteAsync, где закрывается stdin
                // и проверяется TLS close_notify.
                return ValueTask.FromResult<Stream>(new NonOwningStream(stream));
            }
        });
        var connection = new ClientWebSocket();
        connection.Options.HttpVersion = HttpVersion.Version11;
        connection.Options.HttpVersionPolicy = HttpVersionPolicy.RequestVersionExact;
        connection.Options.AddSubProtocol(WssSubProtocol);
        try
        {
            // Дедлайн должен завершать HTTP Upgrade, даже если чтение из pipe ещё не отменилось.
            await connection.ConnectAsync(upgrade, invoker, token).WaitAsync(token);
            if (!string.Equals(connection.SubProtocol, WssSubProtocol, StringComparison.Ordinal))
                throw new AuthenticationException("The WSS peer did not negotiate the required BlockPost subprotocol.");
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static WebSocket CreateStreamWebSocket(Stream stream) =>
        WebSocket.CreateFromStream(stream, isServer: false, subProtocol: null, keepAliveInterval: Timeout.InfiniteTimeSpan);

    private sealed class NonOwningStream(Stream inner) : Stream
    {
        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }
        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override int Read(Span<byte> buffer) => inner.Read(buffer);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.ReadAsync(buffer, cancellationToken);
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            inner.ReadAsync(buffer, offset, count, cancellationToken);
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.WriteAsync(buffer, cancellationToken);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            inner.WriteAsync(buffer, offset, count, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing) { }
        public override ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static void RequireEndpoint(Uri? endpoint, string scheme, string path)
    {
        if (endpoint is null)
            return;
        if (!endpoint.IsAbsoluteUri || endpoint.Scheme != scheme || endpoint.Port <= 0 || endpoint.IdnHost.Contains('%') ||
            endpoint.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6) ||
            !string.Equals(endpoint.OriginalString, $"{scheme}://{Authority(endpoint)}{path}", StringComparison.Ordinal))
            throw new ArgumentException($"The outbound endpoint must use {scheme}://host:port{path}.", nameof(endpoint));
    }

    private static string Authority(Uri endpoint)
    {
        string host = endpoint.HostNameType == UriHostNameType.IPv6 ? $"[{endpoint.IdnHost}]" : endpoint.IdnHost;
        return FormattableString.Invariant($"{host}:{endpoint.Port}");
    }

    private static void StopHelper(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill();
        }
        catch (InvalidOperationException) { }
        catch (Win32Exception) when (process.HasExited) { }
    }

    private sealed class TransportUnavailableException(string message, Exception? inner = null) : IOException(message, inner);

    internal sealed class OutboundCarrier(WebSocket socket, QuicPipeStream transport, bool isWss) : IDisposable
    {
        public WebSocket Socket { get; } = socket;
        public bool IsWss { get; } = isWss;

        public void AbortWssTransport()
        {
            if (IsWss)
                transport.Dispose();
        }

        public async Task CompleteAsync(TimeSpan timeout, CancellationToken token)
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(timeout);
            // Последние кадры могут оставаться в stdin внешнего помощника после
            // завершения внутреннего TLS. Даём помощнику передать их, затем ждём его выхода.
            await transport.CloseWriteAsync().AsTask().WaitAsync(deadline.Token);
            await transport.WaitForSuccessfulExitAsync(deadline.Token);
        }

        public void Dispose()
        {
            try { Socket.Dispose(); }
            finally { transport.Dispose(); }
        }
    }

    internal sealed class QuicPipeStream : Stream
    {
        private readonly Process _process;
        private readonly Stream _input;
        private readonly Stream _output;
        private readonly Stream _diagnostics;
        private readonly Task<bool>? _closeNotify;
        private int _disposed;

        public QuicPipeStream(Process process, bool requireCloseNotify = false)
        {
            _process = process;
            _input = process.StandardInput.BaseStream;
            _output = process.StandardOutput.BaseStream;
            _diagnostics = process.StandardError.BaseStream;
            if (requireCloseNotify)
                _closeNotify = ReadCloseNotifyAsync(_diagnostics);
            else
                _ = DiscardDiagnosticsAsync(_diagnostics);
        }

        public override bool CanRead => _output.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => _input.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => _input.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => _input.FlushAsync(cancellationToken);

        public ValueTask CloseWriteAsync() => _input.DisposeAsync();

        public async Task WaitForSuccessfulExitAsync(CancellationToken token)
        {
            await _process.WaitForExitAsync(token);
            if (_process.ExitCode != 0)
                throw new IOException("Помощник Gateway завершил TLS-поток с ошибкой.");
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer)
        {
            int count = _output.Read(buffer);
            if (count == 0 && !buffer.IsEmpty)
                RequireCloseNotifyAsync(CancellationToken.None).GetAwaiter().GetResult();
            return count;
        }
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int count = await _output.ReadAsync(buffer, cancellationToken);
            if (count == 0 && !buffer.IsEmpty)
                await RequireCloseNotifyAsync(cancellationToken);
            return count;
        }

        public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            _input.Write(buffer);
            _input.Flush();
        }
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            // A small OPEN or ACCEPT frame must leave the parent pipe buffer before the peer can reply.
            await _input.WriteAsync(buffer, cancellationToken);
            await _input.FlushAsync(cancellationToken);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                try { StopHelper(_process); }
                finally
                {
                    try
                    {
                        ClosePipe(_input);
                        ClosePipe(_output);
                        ClosePipe(_diagnostics);
                    }
                    finally { _process.Dispose(); }
                }
            }
            base.Dispose(disposing);
        }

        private static async Task DiscardDiagnosticsAsync(Stream stream)
        {
            try { await stream.CopyToAsync(Stream.Null); }
            catch (Exception error) when (error is IOException or ObjectDisposedException) { }
        }

        private async Task RequireCloseNotifyAsync(CancellationToken token)
        {
            if (_closeNotify is not null && !await _closeNotify.WaitAsync(token))
                throw new IOException("TLS-поток оборвался без подтверждённого close_notify.");
        }

        private static async Task<bool> ReadCloseNotifyAsync(Stream stream)
        {
            // Доверенный локальный помощник отмечает TLS close_notify перед закрытием stdout.
            using var reader = new StreamReader(stream, leaveOpen: true);
            try
            {
                while (await reader.ReadLineAsync() is { } line)
                    if (line == "BLOCKPOST_TLS_CLOSE_NOTIFY")
                        return true;
                return false;
            }
            catch (Exception error) when (error is IOException or ObjectDisposedException) { return false; }
        }

        private static void ClosePipe(Stream stream)
        {
            try { stream.Dispose(); }
            catch (IOException) { }
        }
    }
}
