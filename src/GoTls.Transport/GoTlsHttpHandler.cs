// Copyright 2026 the RU-SAR contributors.
// SPDX-License-Identifier: Apache-2.0
// Adapted from RU-SAR with the cached Windows chain mode removed.

using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

namespace GoTls.Transport;

internal sealed class GoTlsHttpHandler : DelegatingHandler
{
    private static readonly HttpRequestOptionsKey<Uri> OriginalAddress = new("GoTls.OriginalAddress");

    private GoTlsHttpHandler(SocketsHttpHandler inner, string? rootPem, string? clientCertPem,
        string? clientKeyPem, string? serverCertSha256, bool ipv4Only, X509RevocationMode? systemRevocation) : base(inner)
    {
        if (inner.UseProxy || inner.AllowAutoRedirect || inner.ConnectCallback is not null)
            throw new ArgumentException("The Go TLS HTTP transport requires a direct handler with no redirects.", nameof(inner));
        inner.ConnectCallback = (context, token) =>
        {
            if (!context.InitialRequestMessage.Options.TryGetValue(OriginalAddress, out var address) ||
                context.DnsEndPoint.Port != address.Port ||
                !string.Equals(context.DnsEndPoint.Host.Trim('[', ']'), address.IdnHost.Trim('[', ']'),
                    StringComparison.OrdinalIgnoreCase))
                throw new HttpRequestException("The TLS connection does not match the original HTTPS origin.");
            return GoTlsConnection.OpenAsync(address, token, rootPem, clientCertPem, clientKeyPem,
                serverCertSha256, ipv4Only, systemRevocation: systemRevocation);
        };
    }

    public static HttpMessageHandler Create(SocketsHttpHandler inner, string? rootPem = null,
        string? clientCertPem = null, string? clientKeyPem = null, string? serverCertSha256 = null,
        bool ipv4Only = false, X509RevocationMode? systemRevocation = null) => new GoTlsHttpHandler(inner,
            rootPem, clientCertPem, clientKeyPem, serverCertSha256, ipv4Only, systemRevocation);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
    {
        if (request.RequestUri is not { IsAbsoluteUri: true, Scheme: "https", UserInfo.Length: 0 } address)
            throw new HttpRequestException("The Go TLS HTTP transport requires an HTTPS origin.");
        if (request.VersionPolicy == HttpVersionPolicy.RequestVersionExact && request.Version != HttpVersion.Version11)
            throw new HttpRequestException("The Go TLS HTTP transport supports HTTP/1.1.");

        // This handler has its own connection pool. The HTTP URI prevents a second TLS layer,
        // while the only connection callback returns an authenticated, encrypted stream.
        using var translated = new HttpRequestMessage(request.Method,
            new UriBuilder(address) { Scheme = Uri.UriSchemeHttp, Port = address.Port }.Uri)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact
        };
        translated.Options.Set(OriginalAddress, address);
        foreach (var header in request.Headers)
            translated.Headers.TryAddWithoutValidation(header.Key, header.Value);
        translated.Headers.Host ??= address.Authority;
        translated.Content = request.Content;
        try
        {
            var response = await base.SendAsync(translated, token).ConfigureAwait(false);
            response.RequestMessage = request;
            return response;
        }
        catch (HttpRequestException error) when (error.HttpRequestError != HttpRequestError.SecureConnectionError &&
                                                 GoTlsConnection.IsHandshakeFailure(error.InnerException))
        {
            // SocketsHttpHandler classifies callback failures as connection errors by default.
            // A trust failure must remain distinguishable from congestion and safe retry cases.
            throw new HttpRequestException(HttpRequestError.SecureConnectionError, "Go TLS authentication failed.", error);
        }
        finally
        {
            // The original request owns its content, including a potentially streaming body.
            translated.Content = null;
        }
    }
}

internal static class GoTlsConnection
{
    internal static async ValueTask<Stream> OpenAsync(Uri address, CancellationToken token,
        string? rootPem = null, string? clientCertPem = null, string? clientKeyPem = null,
        string? serverCertSha256 = null, bool ipv4Only = false, byte[]? rootDer = null,
        int? loopbackPort = null, X509RevocationMode? systemRevocation = null)
    {
        var path = Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "RuSar.GoTls.exe" : "RuSar.GoTls");
        var start = new ProcessStartInfo(path)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        void AddOption(string name, string? value)
        {
            if (value is null) return;
            start.ArgumentList.Add(name);
            start.ArgumentList.Add(value);
        }
        AddOption("--root-pem", rootPem is null ? null : Path.GetFullPath(rootPem));
        AddOption("--root-der", rootDer is null ? null : Convert.ToBase64String(rootDer));
        AddOption("--client-cert", clientCertPem is null ? null : Path.GetFullPath(clientCertPem));
        AddOption("--client-key", clientKeyPem is null ? null : Path.GetFullPath(clientKeyPem));
        AddOption("--server-cert-sha256", serverCertSha256);
        AddOption("--loopback-port", loopbackPort?.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (ipv4Only) start.ArgumentList.Add("--ipv4-only");
        var verifySystemChain = rootPem is null && rootDer is null && systemRevocation is not null;
        if (verifySystemChain) start.ArgumentList.Add("--verify-peer-chain");
        start.ArgumentList.Add("--");
        start.ArgumentList.Add(address.IdnHost.Trim('[', ']'));
        start.ArgumentList.Add(address.Port.ToString(System.Globalization.CultureInfo.InvariantCulture));

        token.ThrowIfCancellationRequested();
        Process process;
        try
        {
            process = Process.Start(start) ?? throw HandshakeFailure("The trusted Go TLS helper did not start.");
        }
        catch (System.ComponentModel.Win32Exception error)
        {
            throw HandshakeFailure("The trusted Go TLS helper is unavailable.", error);
        }

        var stdin = process.StandardInput;
        var stdout = process.StandardOutput;
        var stderr = process.StandardError;
        try
        {
            var reply = await ReadReplyAsync(stderr, token).ConfigureAwait(false);
            if (reply == "RUSAR_GO_TLS_ERROR connect")
                throw new HttpRequestException(HttpRequestError.ConnectionError, "Could not connect to the HTTPS origin.");
            if (verifySystemChain)
            {
                if (reply?.StartsWith("RUSAR_GO_TLS_CHAIN ", StringComparison.Ordinal) != true ||
                    !CheckSystemChain(reply[19..], systemRevocation!.Value))
                    throw HandshakeFailure("The TLS certificate failed the Windows chain policy.");
                await stdin.BaseStream.WriteAsync(new byte[] { 1 }, token).ConfigureAwait(false);
                reply = await ReadReplyAsync(stderr, token).ConfigureAwait(false);
            }
            if (reply != "RUSAR_GO_TLS_READY")
                throw HandshakeFailure("The Go TLS helper did not establish an authenticated TLS 1.3 connection.");
            return new ProcessTlsStream(process, stdin, stdout, stderr);
        }
        catch
        {
            Stop(process);
            stdin.BaseStream.Dispose();
            stdout.Dispose();
            stderr.Dispose();
            throw;
        }
    }

    private static Task<string?> ReadReplyAsync(StreamReader reader, CancellationToken token) =>
        reader.ReadLineAsync(token).AsTask().WaitAsync(token);

    internal static bool IsHandshakeFailure(Exception? error)
    {
        for (; error is not null; error = error.InnerException)
            if (error is HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError }) return true;
        return false;
    }

    private static HttpRequestException HandshakeFailure(string content, Exception? cause = null) =>
        new(HttpRequestError.SecureConnectionError, content, cause);

    private static bool CheckSystemChain(string encoded, X509RevocationMode mode)
    {
        if (encoded.Length > 90000) return false;
        var parts = encoded.Split(',');
        if (parts.Length is < 1 or > 8) return false;
        var certificates = new X509Certificate2[parts.Length];
        try
        {
            using var chain = new X509Chain();
            chain.ChainPolicy.DisableCertificateDownloads = mode != X509RevocationMode.Online;
            chain.ChainPolicy.RevocationMode = mode;
            chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            for (var index = 0; index < parts.Length; index++)
            {
                var der = Convert.FromBase64String(parts[index]);
                if (der.Length is 0 or > 8192) return false;
                certificates[index] = X509CertificateLoader.LoadCertificate(der);
                if (index > 0) chain.ChainPolicy.ExtraStore.Add(certificates[index]);
            }
            return chain.Build(certificates[0]);
        }
        catch (CryptographicException) { return false; }
        catch (FormatException) { return false; }
        finally
        {
            foreach (var certificate in certificates) certificate?.Dispose();
        }
    }

    private static void Stop(Process process)
    {
        try
        {
            if (!process.HasExited) process.Kill();
        }
        catch (InvalidOperationException) { }
        catch (System.ComponentModel.Win32Exception) { }
        finally { process.Dispose(); }
    }

    // The child owns the socket and the TLS state. These pipes are private inherited handles.
    private sealed class ProcessTlsStream(Process process, StreamWriter stdin, StreamReader stdout,
        StreamReader stderr) : Stream
    {
        private readonly Stream _input = stdin.BaseStream;
        private Stream Output => stdout.BaseStream;
        private int _disposed;

        public override bool CanRead => Volatile.Read(ref _disposed) == 0;
        public override bool CanWrite => CanRead;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Flush() => _input.Flush();
        public override Task FlushAsync(CancellationToken token) => _input.FlushAsync(token);
        public override void Write(byte[] buffer, int offset, int count) => _input.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken token = default) =>
            _input.WriteAsync(buffer, token);

        public override int Read(byte[] buffer, int offset, int count)
        {
            var read = Output.Read(buffer, offset, count);
            if (read == 0 && count != 0)
            {
                process.WaitForExit();
                CheckExit();
            }
            return read;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken token = default)
        {
            var read = await Output.ReadAsync(buffer, token).ConfigureAwait(false);
            if (read == 0 && !buffer.IsEmpty)
            {
                await process.WaitForExitAsync(token).ConfigureAwait(false);
                CheckExit();
            }
            return read;
        }

        private void CheckExit()
        {
            if (process.ExitCode != 0) throw new IOException("The Go TLS stream closed with an error.");
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                Stop(process);
                _input.Dispose();
                stdout.Dispose();
                stderr.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
