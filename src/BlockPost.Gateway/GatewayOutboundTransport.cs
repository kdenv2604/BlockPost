using System.ComponentModel;
using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;

internal static class GatewayOutboundTransport
{
    private static readonly SslApplicationProtocol StreamProtocol = new("blockpost-inner-stream/1");

    public static async Task<WebSocket> ConnectAsync(Uri? quic, Uri? wss, Uri? tcp, string? quicHelper,
        TimeSpan perTransportTimeout, CancellationToken stopping)
    {
        RequireEndpoint(quic, "quic", "");
        RequireEndpoint(wss, "wss", "/blockpost/v1/tunnel");
        RequireEndpoint(tcp, "tls", "");
        if (quic is null && wss is null && tcp is null)
            throw new ArgumentException("At least one outbound transport endpoint is required.");
        if (quic is not null && quicHelper is not null && !Path.IsPathFullyQualified(quicHelper))
            throw new ArgumentException("The QUIC helper path must be absolute.", nameof(quicHelper));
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
                var connection = await ConnectOneAsync(endpoint, quicHelper, timeout.Token);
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

    private static Task<WebSocket> ConnectOneAsync(Uri endpoint, string? quicHelper, CancellationToken token) =>
        endpoint.Scheme switch
        {
            "quic" => ConnectQuicAsync(endpoint, quicHelper, token),
            "wss" => ConnectWssAsync(endpoint, token),
            "tls" => ConnectTcpAsync(endpoint, token),
            _ => throw new InvalidOperationException("Unknown outbound transport.")
        };

    private static async Task<WebSocket> ConnectQuicAsync(Uri endpoint, string? helper, CancellationToken token)
    {
        if (helper is null)
            throw new TransportUnavailableException("No QUIC helper is installed.");

        var start = new ProcessStartInfo(helper)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        start.ArgumentList.Add("dial-inner");
        start.ArgumentList.Add(Authority(endpoint));
        start.ArgumentList.Add(endpoint.IdnHost);
        Process process;
        try
        {
            process = Process.Start(start) ?? throw new IOException("Could not start the QUIC helper.");
        }
        catch (Win32Exception error) when (error.NativeErrorCode is 2 or 3)
        {
            throw new TransportUnavailableException("The QUIC helper could not be found.", error);
        }

        QuicPipeStream? stream = null;
        try
        {
            stream = new QuicPipeStream(process);
            var status = new byte[1];
            // Anonymous subprocess pipes may leave an OS read pending when cancellation is requested.
            // Waiting with the token lets cleanup kill the helper and close both pipes on timeout.
            int count = await stream.ReadAsync(status.AsMemory(), token).AsTask().WaitAsync(token);
            token.ThrowIfCancellationRequested();
            if (count != 1)
                throw new InvalidDataException("The QUIC helper ended before reporting its status.");
            return status[0] switch
            {
                0 => CreateStreamWebSocket(stream),
                1 => throw new TransportUnavailableException("The QUIC peer is unavailable."),
                2 => throw new AuthenticationException("The QUIC helper rejected the authenticated transport."),
                _ => throw new InvalidDataException("The QUIC helper returned an invalid status.")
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

    private static async Task<WebSocket> ConnectWssAsync(Uri endpoint, CancellationToken token)
    {
        using var invoker = new HttpMessageInvoker(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls13,
                // Schannel отклоняет запрет возобновления на клиенте до проверки сертификата.
                // Новый внутренний TLS требуется при каждом открытии маршрута.
                AllowTlsResume = OperatingSystem.IsWindows(),
                RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                    GatewayTlsCertificate.AcceptCarrier(endpoint.IdnHost, certificate, chain, errors)
            }
        });
        var connection = new ClientWebSocket();
        try
        {
            await connection.ConnectAsync(endpoint, invoker, token);
            return connection;
        }
        catch (WebSocketException error) when (error.InnerException is HttpRequestException request &&
            IsUnavailableHttpConnection(request))
        {
            connection.Dispose();
            throw new TransportUnavailableException("The WSS peer is unavailable.", error);
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static async Task<WebSocket> ConnectTcpAsync(Uri endpoint, CancellationToken token)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        SslStream? ssl = null;
        try
        {
            try { await socket.ConnectAsync(endpoint.IdnHost, endpoint.Port, token); }
            catch (SocketException error) when (IsUnavailableSocket(error))
            {
                throw new TransportUnavailableException("The TCP peer is unavailable.", error);
            }

            ssl = new SslStream(new NetworkStream(socket, ownsSocket: true));
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = endpoint.IdnHost,
                EnabledSslProtocols = SslProtocols.Tls13,
                AllowTlsResume = OperatingSystem.IsWindows(),
                RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                    GatewayTlsCertificate.AcceptCarrier(endpoint.IdnHost, certificate, chain, errors),
                ApplicationProtocols = [StreamProtocol]
            }, token);
            if (ssl.NegotiatedApplicationProtocol != StreamProtocol)
                throw new AuthenticationException("The TLS peer did not negotiate the BlockPost stream protocol.");
            return CreateStreamWebSocket(ssl);
        }
        catch
        {
            try { ssl?.Dispose(); }
            finally { socket.Dispose(); }
            throw;
        }
    }

    private static WebSocket CreateStreamWebSocket(Stream stream) =>
        WebSocket.CreateFromStream(stream, isServer: false, subProtocol: null, keepAliveInterval: Timeout.InfiniteTimeSpan);

    private static bool IsUnavailableHttpConnection(HttpRequestException error) =>
        error.HttpRequestError == HttpRequestError.NameResolutionError ||
        error.HttpRequestError == HttpRequestError.ConnectionError &&
        error.InnerException is SocketException socket && IsUnavailableSocket(socket);

    private static bool IsUnavailableSocket(SocketException error) => error.SocketErrorCode is
        SocketError.ConnectionRefused or SocketError.HostUnreachable or SocketError.NetworkUnreachable or
        SocketError.NetworkDown or SocketError.HostDown or SocketError.TimedOut or SocketError.HostNotFound or
        SocketError.TryAgain or SocketError.NoData or SocketError.AddressFamilyNotSupported or
        SocketError.ProtocolNotSupported or SocketError.SocketNotSupported;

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

    private sealed class QuicPipeStream : Stream
    {
        private readonly Process _process;
        private readonly Stream _input;
        private readonly Stream _output;
        private readonly Stream _diagnostics;
        private int _disposed;

        public QuicPipeStream(Process process)
        {
            _process = process;
            _input = process.StandardInput.BaseStream;
            _output = process.StandardOutput.BaseStream;
            _diagnostics = process.StandardError.BaseStream;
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

        public override int Read(byte[] buffer, int offset, int count) => _output.Read(buffer, offset, count);
        public override int Read(Span<byte> buffer) => _output.Read(buffer);
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _output.ReadAsync(buffer, offset, count, cancellationToken);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _output.ReadAsync(buffer, cancellationToken);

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

        private static void ClosePipe(Stream stream)
        {
            try { stream.Dispose(); }
            catch (IOException) { }
        }
    }
}
