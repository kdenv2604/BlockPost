using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BlockPost.Exchange;

internal sealed class GatewayTlsChannel : IAsyncDisposable
{
    private const string CertificateName = "blockpost-gateway.invalid";

    private GatewayTlsChannel(SslStream stream, string peerSigningSpki)
    {
        Stream = stream;
        PeerSigningSpki = peerSigningSpki;
    }

    public SslStream Stream { get; }
    public string PeerSigningSpki { get; }

    public static X509Certificate2 CreateCertificate(ECDsa signing)
    {
        using var checkedKey = CompactJose.ImportSignatureKey(signing.ExportSubjectPublicKeyInfo());
        var request = new CertificateRequest($"CN={CertificateName}", signing, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(CertificateName);
        request.CertificateExtensions.Add(names.Build());

        // Сертификат переносит открытый ключ шлюза. Ключи трафика создаёт новое рукопожатие TLS.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var certificate = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(1));
        if (!OperatingSystem.IsWindows())
            return certificate;

        // Schannel требует ключ в контейнере ОС. Импорт без PersistKeySet оставляет контейнер временным.
        using (certificate)
        {
            string password = RandomNumberGenerator.GetHexString(64);
            byte[] pkcs12 = certificate.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);
            try { return X509CertificateLoader.LoadPkcs12(pkcs12, password, X509KeyStorageFlags.UserKeySet); }
            finally { CryptographicOperations.ZeroMemory(pkcs12); }
        }
    }

    public static Task<GatewayTlsChannel> ConnectAsync(WebSocket socket, X509Certificate2 certificate,
        string? expectedSpki, CancellationToken token) =>
        AuthenticateAsync(socket, certificate, expectedSpki, server: false, token);

    public static Task<GatewayTlsChannel> AcceptAsync(WebSocket socket, X509Certificate2 certificate,
        CancellationToken token) => AuthenticateAsync(socket, certificate, null, server: true, token);

    private static async Task<GatewayTlsChannel> AuthenticateAsync(WebSocket socket, X509Certificate2 certificate,
        string? expectedSpki, bool server, CancellationToken token)
    {
        string? peerSigningSpki = null;
        var stream = new SslStream(new WebSocketStream(socket), leaveInnerStreamOpen: false, (_, remote, _, errors) =>
        {
            peerSigningSpki = ReadPeerSigningSpki(remote, errors, expectedSpki);
            return peerSigningSpki is not null;
        });
        try
        {
            // Сервер запрещает возобновление ради нового ECDHE и проверки обоих ключей в каждом туннеле.
            if (server)
                await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = certificate,
                    ClientCertificateRequired = true,
                    EnabledSslProtocols = SslProtocols.Tls13,
                    AllowTlsResume = false,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, token);
            else
                await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = CertificateName,
                    LocalCertificateSelectionCallback = (_, _, _, _, _) => certificate,
                    ClientCertificates = [certificate],
                    EnabledSslProtocols = SslProtocols.Tls13,
                    // При клиентском запрете Schannel завершает TLS 1.3 с SEC_E_INTERNAL_ERROR.
                    // Сервер сохраняет запрет, а клиент требует вызова проверки ключа ниже.
                    AllowTlsResume = OperatingSystem.IsWindows(),
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, token);

            if (peerSigningSpki is null || stream.SslProtocol != SslProtocols.Tls13 || !stream.IsMutuallyAuthenticated)
                throw new AuthenticationException("Шлюзы не завершили взаимную проверку TLS 1.3.");
            return new GatewayTlsChannel(stream, peerSigningSpki);
        }
        catch
        {
            await stream.DisposeAsync();
            throw;
        }
    }

    private static string? ReadPeerSigningSpki(X509Certificate? remote, SslPolicyErrors errors, string? expectedSpki)
    {
        if (remote is null || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != 0)
            return null;
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(remote.GetRawCertData());
            GatewayTlsCertificate.RequireEcdsa(certificate);
            if (!certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData))
                return null;
            using var key = certificate.GetECDsaPublicKey();
            if (key is null)
                return null;
            byte[] spki = key.ExportSubjectPublicKeyInfo();
            using var checkedKey = CompactJose.ImportSignatureKey(spki);
            string encoded = Convert.ToBase64String(spki);
            if (expectedSpki is not null && !string.Equals(expectedSpki, encoded, StringComparison.Ordinal))
                return null;

            // Самоподписанный сертификат проверяется локально. Допуск определяется закреплённым SPKI в режиме
            // повторного соединения, а при первом знакомстве решение принимает вызывающий код.
            using var chain = new X509Chain();
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(certificate);
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.DisableCertificateDownloads = true;
            return chain.Build(certificate) ? encoded : null;
        }
        catch (Exception error) when (error is CryptographicException or AuthenticationException) { return null; }
    }

    public ValueTask DisposeAsync() => Stream.DisposeAsync();

    private sealed class WebSocketStream(WebSocket socket) : Stream
    {
        private const int ChunkBytes = 16 * 1024;
        private const int MaximumEmptyChunks = 16;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }
        public override Task FlushAsync(CancellationToken cancellationToken) =>
            cancellationToken.IsCancellationRequested ? Task.FromCanceled(cancellationToken) : Task.CompletedTask;

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (buffer.IsEmpty)
                return 0;
            for (int attempt = 0; attempt < MaximumEmptyChunks; attempt++)
            {
                var frame = await socket.ReceiveAsync(buffer, cancellationToken);
                // Только TLS close_notify завершает чтение. Внешнее закрытие до него считается обрывом.
                if (frame.MessageType != WebSocketMessageType.Binary)
                    throw new IOException("Получено недопустимое сообщение транспортного туннеля TLS.");
                if (frame.Count != 0)
                    return frame.Count;
            }
            throw new IOException("Получено слишком много пустых сообщений транспортного туннеля TLS.");
        }

        public override void Write(byte[] buffer, int offset, int count) =>
            WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            while (!buffer.IsEmpty)
            {
                int count = Math.Min(ChunkBytes, buffer.Length);
                await socket.SendAsync(buffer[..count], WebSocketMessageType.Binary, true, cancellationToken);
                buffer = buffer[count..];
            }
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
