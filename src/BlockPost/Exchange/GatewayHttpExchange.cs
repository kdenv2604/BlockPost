using System.Buffers;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace BlockPost.Exchange;

/// <summary>Однократный HTTP-обмен с доверенным BlockPost по общему профилю blockpost-v1.</summary>
public sealed class GatewayHttpExchange : IDisposable
{
    private const string JoseMediaType = "application/jose";

    private readonly Uri _endpoint;
    private readonly byte[] _signingSpki;
    private readonly byte[] _encryptionSpki;
    private readonly string _signerId;
    private readonly string _recipientId;
    private readonly string _role;
    private readonly int _maximumEnvelopeBytes;
    private readonly int _maximumBodyBytes;
    private readonly long _lifetimeSeconds;
    private readonly TimeSpan _timeout;
    private readonly ExchangeProtocol _protocol;
    private readonly HttpClient _http;

    /// <param name="endpoint">Точный адрес входа защищённых конвертов удалённого узла.</param>
    /// <param name="signingSpki">Заранее проверенный открытый ключ подписи удалённого узла.</param>
    /// <param name="encryptionSpki">Заранее проверенный открытый ключ шифрования удалённого узла.</param>
    /// <param name="role">Разрешённая вызывающей стороной роль отправителя, client или gateway.</param>
    public GatewayHttpExchange(Uri endpoint, ReadOnlySpan<byte> signingSpki, ReadOnlySpan<byte> encryptionSpki,
        string role, int maxEnvelopeBytes, int maxBodyBytes, TimeSpan lifetime, TimeSpan timeout, bool allowHttp = false)
        : this(endpoint, signingSpki, encryptionSpki, role, maxEnvelopeBytes, maxBodyBytes, lifetime, timeout, allowHttp, null)
    {
    }

    public GatewayHttpExchange(Uri endpoint, ReadOnlySpan<byte> signingSpki, ReadOnlySpan<byte> encryptionSpki,
        string role, int maxEnvelopeBytes, int maxBodyBytes, TimeSpan lifetime, TimeSpan timeout, bool allowHttp,
        int? gatewayConnectPort)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!endpoint.IsAbsoluteUri ||
            (endpoint.Scheme != Uri.UriSchemeHttps &&
                !((allowHttp || gatewayConnectPort.HasValue) && endpoint.Scheme == Uri.UriSchemeHttp)) ||
            endpoint.Host.Length == 0 || endpoint.UserInfo.Length != 0 || endpoint.Query.Length != 0 ||
            endpoint.Fragment.Length != 0)
            throw new ArgumentException("Требуется адрес входа BlockPost без учётных данных, query и фрагмента. " +
                "HTTP требует явного разрешения.", nameof(endpoint));
        if (role is not (ExchangeProtocol.ClientRole or ExchangeProtocol.GatewayRole))
            throw new ArgumentException("Неизвестная роль отправителя BlockPost.", nameof(role));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEnvelopeBytes);
        ArgumentOutOfRangeException.ThrowIfNegative(maxBodyBytes);
        if (lifetime <= TimeSpan.Zero || lifetime.Ticks % TimeSpan.TicksPerSecond != 0)
            throw new ArgumentException("Срок действия запроса должен составлять целое положительное число секунд.", nameof(lifetime));
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMilliseconds(uint.MaxValue - 1))
            throw new ArgumentException("Недопустимое время ожидания ответа BlockPost.", nameof(timeout));

        _signingSpki = signingSpki.ToArray();
        _encryptionSpki = encryptionSpki.ToArray();
        using var signingKey = CompactJose.ImportSignatureKey(_signingSpki);
        using var encryptionKey = CompactJose.ImportRecipientKey(_encryptionSpki);
        _signerId = CompactJose.GetKeyId(_signingSpki);
        _recipientId = CompactJose.GetKeyId(_encryptionSpki);
        _endpoint = endpoint;
        _role = role;
        _maximumEnvelopeBytes = maxEnvelopeBytes;
        _maximumBodyBytes = maxBodyBytes;
        _lifetimeSeconds = lifetime.Ticks / TimeSpan.TicksPerSecond;
        _timeout = timeout;
        _protocol = new ExchangeProtocol(new CompactJose(maxEnvelopeBytes));
        _http = ExchangeHttpTransport.Create(endpoint, new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            AutomaticDecompression = DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.Zero,
            MaxResponseDrainSize = 0,
            ActivityHeadersPropagator = null
        }, gatewayConnectPort: gatewayConnectPort);
    }

    /// <summary>Возвращает проверенный ответ или локальную ошибку. Переданным ключом владеет вызывающая сторона.</summary>
    public async Task<ReplyContent> SendAsync(string origin, string target, string method,
        ExchangeHeader[] headers, byte[] body, ECDsa signer, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(signer);
        cancellationToken.ThrowIfCancellationRequested();
        if (body is null || headers is null)
            return LocalError(400, "Запрос не соответствует формату BlockPost.");
        if (body.Length > _maximumBodyBytes)
            return LocalError(413, "Тело запроса превышает настроенный лимит.");

        string requestId = ExchangeProtocol.CreateRequestId();
        byte[] replyKey = ExchangeProtocol.CreateReplyKey();
        byte[] requestBody = body.ToArray();
        try
        {
            string requestJws;
            try
            {
                using var recipient = CompactJose.ImportRecipientKey(_encryptionSpki);
                string senderKeyId = CompactJose.GetKeyId(signer.ExportSubjectPublicKeyInfo());
                var content = new RequestContent(origin, target, method, headers.ToArray(), requestBody, replyKey);
                long issued = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                requestJws = _protocol.SealRequest(content, _role, requestId, issued,
                    checked(issued + _lifetimeSeconds), signer, senderKeyId, recipient, _recipientId);
            }
            catch (FormatException)
            {
                return LocalError(400, "Запрос не соответствует формату или лимитам BlockPost.");
            }

            using var message = new HttpRequestMessage(HttpMethod.Post, _endpoint)
            {
                Version = HttpVersion.Version11,
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = new ByteArrayContent(Encoding.ASCII.GetBytes(requestJws))
            };
            // Как и в клиентском обмене, явное тело, отсутствие Expect и новое соединение
            // исключают штатный повтор после EOF до заголовков ответа. Наша логика повторов не выполняет.
            message.Headers.ExpectContinue = false;
            message.Headers.ConnectionClose = true;
            message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(JoseMediaType));
            message.Content.Headers.ContentType = new MediaTypeHeaderValue(JoseMediaType);

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(_timeout);
            try
            {
                using var response = await _http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
                string replyJws = await ReadReply(response, deadline.Token);
                using var peerSigner = CompactJose.ImportSignatureKey(_signingSpki);
                var reply = _protocol.OpenReply(replyJws, requestId, requestJws, replyKey, peerSigner, _signerId);
                if (reply.Body.Length > _maximumBodyBytes || reply.StatusCode < 200)
                {
                    CryptographicOperations.ZeroMemory(reply.Body);
                    return UnknownOutcome();
                }
                return reply;
            }
            catch (Exception error) when (error is HttpRequestException or IOException or InvalidDataException or
                CryptographicException or FormatException or JsonException ||
                error is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                // После отправки отсутствие проверенного ответа не доказывает, что backend
                // не выполнил операцию. Ошибка не даёт вызывающему оснований для повтора.
                return UnknownOutcome();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(replyKey);
            CryptographicOperations.ZeroMemory(requestBody);
        }
    }

    public void Dispose() => _http.Dispose();

    private async Task<string> ReadReply(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (response.StatusCode != HttpStatusCode.OK ||
            !string.Equals(response.Content.Headers.ContentType?.MediaType, JoseMediaType, StringComparison.OrdinalIgnoreCase) ||
            response.Content.Headers.ContentEncoding.Count != 0 ||
            response.Content.Headers.ContentLength > _maximumEnvelopeBytes)
            throw new InvalidDataException("Удалённый узел не вернул ответ BlockPost v1 в допустимом формате.");

        byte[] buffer = ArrayPool<byte>.Shared.Rent(8192);
        try
        {
            using var body = new MemoryStream();
            using Stream input = await response.Content.ReadAsStreamAsync(cancellationToken);
            while (true)
            {
                long available = (long)_maximumEnvelopeBytes - body.Length + 1;
                int count = await input.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, available)), cancellationToken);
                if (count == 0)
                    break;
                if (body.Length + count > _maximumEnvelopeBytes || !Ascii.IsValid(buffer.AsSpan(0, count)))
                    throw new InvalidDataException("Недопустимый размер или кодировка ответа BlockPost v1.");
                body.Write(buffer, 0, count);
            }
            if (body.Length == 0)
                throw new InvalidDataException("Удалённый узел вернул пустой ответ.");
            return Encoding.ASCII.GetString(body.GetBuffer(), 0, checked((int)body.Length));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private static ReplyContent UnknownOutcome() => LocalError(502, "Результат запроса неизвестен.");

    private static ReplyContent LocalError(int status, string text) =>
        new(status, [new("Content-Type", "text/plain; charset=utf-8"), new("Cache-Control", "no-store")],
            Encoding.UTF8.GetBytes(text));
}
