using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using BlockPost.Exchange;
using BlockPost.Security;

internal static class GatewayIntroductionClient
{
    public const string KeysPath = "/blockpost/v1/introduction-keys";

    private const int MaximumConfigBytes = 8192;
    private const int MaximumPemCharacters = 32768;

    private sealed record IntroductionConfig(string Name, string Address, string Peer,
        string CertificateFile, string PrivateKeyFile);
    public sealed record PeerKeys(string SigningSpki, string EncryptionSpki);

    public static async Task<PeerKeys> IntroduceAsync(string configPath, IExchangeKeyStore keyStore,
        long maximumLifetimeSeconds, TimeSpan timeout, CancellationToken stopping = default)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping);
        deadline.CancelAfter(timeout);
        var cancellation = deadline.Token;
        using var configFile = OpenRegularFile(configPath);
        var config = CompactJose.Deserialize<IntroductionConfig>(
            (await ReadBoundedAsync(configFile, MaximumConfigBytes, cancellation)).Span);
        Uri peer = ReadOrigin(config.Peer);
        using var certificate = await ReadClientCertificateAsync(config, cancellation);
        using var ownKeys = keyStore.Load();

        // The HTTPS origin authenticates bootstrap keys. Keep the client credential on that origin
        // and use the platform's normal server certificate and hostname checks for both requests.
        using var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false,
            ClientCertificateOptions = ClientCertificateOption.Manual
        };
        handler.ClientCertificates.Add(certificate);
        using var client = new HttpClient(handler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };

        using var requestKeys = new HttpRequestMessage(HttpMethod.Get, new Uri(peer, KeysPath));
        var peerKeys = CompactJose.Deserialize<PeerKeys>(
            (await SendAsync(client, requestKeys, "application/json", cancellation)).Span);
        byte[] signingSpki = DecodeCanonicalBase64(peerKeys.SigningSpki);
        using var signer = CompactJose.ImportSignatureKey(signingSpki);
        using var recipient = CompactJose.ImportRecipientKey(DecodeCanonicalBase64(peerKeys.EncryptionSpki));

        byte[] replyKey = ExchangeProtocol.CreateReplyKey();
        try
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var introduction = PeerIntroductionProtocol.Seal(peer, ExchangeProtocol.GatewayRole,
                new PeerIntroductionIdentity(config.Name, config.Address), now, checked(now + maximumLifetimeSeconds),
                ownKeys.SigningKey, recipient, replyKey);
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(peer, PeerIntroductionProtocol.Path))
            {
                Content = new ByteArrayContent(introduction.Body)
            };
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            string acknowledgement = Encoding.ASCII.GetString(
                (await SendAsync(client, request, "application/jose", cancellation)).Span);
            if (!PeerIntroductionProtocol.VerifyAcknowledgement(acknowledgement, introduction, replyKey, signer,
                    CompactJose.GetKeyId(signingSpki)))
                throw new CryptographicException("The peer did not acknowledge the introduction.");

            return peerKeys;
        }
        finally { CryptographicOperations.ZeroMemory(replyKey); }
    }

    private static Uri ReadOrigin(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            !uri.IsWellFormedOriginalString() || uri.Host.Length == 0 || uri.UserInfo.Length != 0 ||
            uri.AbsolutePath != "/" || uri.Query.Length != 0 || uri.Fragment.Length != 0)
            throw new InvalidDataException("A peer must be an absolute HTTPS origin.");

        // Uri normalizes dot segments, so check that the supplied origin has no path beyond a slash.
        ReadOnlySpan<char> authority = value.AsSpan("https://".Length);
        int delim = authority.IndexOfAny('/', '?', '#');
        if (delim >= 0 && !authority[delim..].SequenceEqual("/"))
            throw new InvalidDataException("A peer must be an absolute HTTPS origin.");

        return uri;
    }

    private static async Task<X509Certificate2> ReadClientCertificateAsync(IntroductionConfig config,
        CancellationToken cancellation)
    {
        using var certificateFile = OpenRegularFile(config.CertificateFile);
        using var certificateReader = new StreamReader(certificateFile);
        char[] certificate = new char[MaximumPemCharacters + 1];
        int certificateLength = await certificateReader.ReadBlockAsync(certificate.AsMemory(), cancellation);
        using var keyFile = OpenRegularFile(config.PrivateKeyFile, requirePrivate: true);
        using var keyReader = new StreamReader(keyFile);
        char[] key = new char[MaximumPemCharacters + 1];
        try
        {
            int keyLength = await keyReader.ReadBlockAsync(key.AsMemory(), cancellation);
            if (certificateLength is 0 or > MaximumPemCharacters || keyLength is 0 or > MaximumPemCharacters)
                throw new InvalidDataException("Invalid client certificate or key file size.");

            return GatewayTlsCertificate.PrepareForTls(
                X509Certificate2.CreateFromPem(certificate.AsSpan(0, certificateLength), key.AsSpan(0, keyLength)));
        }
        finally { Array.Clear(key); }
    }

    private static FileStream OpenRegularFile(string path, bool requirePrivate = false)
    {
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        const UnixFileMode ownerRead = UnixFileMode.UserRead;
        const UnixFileMode ownerReadWrite = ownerRead | UnixFileMode.UserWrite;

        if (!Path.IsPathFullyQualified(path) || Path.EndsInDirectorySeparator(path) ||
            (File.GetAttributes(path) & excluded) != 0)
            throw new InvalidDataException("An absolute path to a regular file is required.");
        if (requirePrivate && !OperatingSystem.IsWindows() &&
            File.GetUnixFileMode(path) is not (ownerRead or ownerReadWrite))
            throw new UnauthorizedAccessException("The client private key must be owner-only (0400 or 0600).");

        return File.Open(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.Read,
            Options = FileOptions.Asynchronous
        });
    }

    private static async Task<ReadOnlyMemory<byte>> SendAsync(HttpClient client, HttpRequestMessage request,
        string contentType, CancellationToken cancellation)
    {
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellation);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new HttpRequestException("The peer rejected the introduction request.", null, response.StatusCode);

        int limit = PeerIntroductionProtocol.MaximumWireBytes;
        var headers = response.Content.Headers;
        if (!string.Equals(headers.ContentType?.MediaType, contentType, StringComparison.OrdinalIgnoreCase) ||
            headers.ContentEncoding.Count != 0 || headers.ContentLength > limit)
            throw new InvalidDataException("Unexpected introduction response.");
        using var stream = await response.Content.ReadAsStreamAsync(cancellation);
        return await ReadBoundedAsync(stream, limit, cancellation);
    }

    private static async Task<ReadOnlyMemory<byte>> ReadBoundedAsync(Stream stream, int limit,
        CancellationToken cancellation)
    {
        byte[] buffer = new byte[limit + 1];
        int length = await stream.ReadAtLeastAsync(buffer, buffer.Length, false, cancellation);
        if (length == 0 || length > limit)
            throw new InvalidDataException("Invalid introduction message size.");
        return buffer.AsMemory(0, length);
    }

    private static byte[] DecodeCanonicalBase64(string value)
    {
        byte[] decoded = Convert.FromBase64String(value);
        if (!string.Equals(Convert.ToBase64String(decoded), value, StringComparison.Ordinal))
            throw new FormatException("A peer public key must use canonical Base64.");
        return decoded;
    }
}
