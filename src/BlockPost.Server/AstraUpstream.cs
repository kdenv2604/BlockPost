using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Text;
using BlockPost.Exchange;

internal sealed class AstraUpstream : IDisposable
{
    private static readonly HashSet<string> RemovedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authentication-Info", "Proxy-Authorization",
        "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade", "Host", "Content-Length"
    };

    private readonly HttpClient _client;
    private readonly HttpRouteTable _routes;
    private readonly int _maximumBodyBytes;

    public AstraUpstream(HttpRouteTable routes, int maximumBodyBytes)
    {
        ArgumentNullException.ThrowIfNull(routes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumBodyBytes);
        _routes = routes;
        _maximumBodyBytes = maximumBodyBytes;
        _client = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.None,
            MaxResponseDrainSize = 0,
            ActivityHeadersPropagator = null,
            RequestHeaderEncodingSelector = static (_, _) => Encoding.Latin1,
            ResponseHeaderEncodingSelector = static (_, _) => Encoding.Latin1
        }) { Timeout = Timeout.InfiniteTimeSpan };
    }

    /// <summary>Проверяет запрос и формирует сообщение до резервирования отправки в журнале обмена.</summary>
    public HttpRequestMessage Prepare(RequestContent request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Prepare(request.Origin, request.Target, request.Method, request.Headers,
            request.Body?.LongLength, _maximumBodyBytes, () => new ByteArrayContent(request.Body!));
    }

    /// <summary>Готовит одноразовую потоковую отправку. После создания сообщения оно владеет потоком.</summary>
    public HttpRequestMessage Prepare(string origin, string target, string method, ExchangeHeader[] headers,
        Stream body, long length)
    {
        ArgumentNullException.ThrowIfNull(body);
        if (!body.CanRead || body.CanSeek && body.Length - body.Position != length)
            throw new InvalidDataException("Поток тела запроса недоступен или его длина не совпадает с заявленной.");
        return Prepare(origin, target, method, headers, length, maximumBodyBytes: null,
            () => new SingleUseContent(body, length));
    }

    private HttpRequestMessage Prepare(string origin, string target, string method, ExchangeHeader[] headers,
        long? length, long? maximumBodyBytes, Func<HttpContent> createContent)
    {
        if (!_routes.TryResolve(origin, target, out var destination))
            throw new InvalidDataException("Адрес запроса отсутствует в карте разрешённых назначений.");
        if (!IsToken(method) || method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase) ||
            method.Equals("TRACE", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("HTTP-метод запроса не поддерживается.");
        if (length is null or < 0 || maximumBodyBytes is { } maximum && length > maximum)
            throw new InvalidDataException("Тело запроса превышает лимит обмена.");
        if (headers is null)
            throw new InvalidDataException("Отсутствует список HTTP-заголовков.");

        var connectionOptions = CollectConnectionOptions(headers);
        if (connectionOptions.Contains("Upgrade") ||
            headers.Any(header => header.Name.Equals("Upgrade", StringComparison.OrdinalIgnoreCase)))
            throw new InvalidDataException("Смена протокола не поддерживается.");

        // Для запроса без HttpContent HTTP/1.1-клиент .NET может повторить отправку
        // после EOF перед статусом. Явное содержимое и отсутствие Expect исключают эту ветку.
        var content = createContent();
        var message = new HttpRequestMessage(new HttpMethod(method), destination.UpstreamUri)
        {
            Version = HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = content
        };
        try
        {
            message.Headers.Host = destination.HostHeader;
            foreach (var header in headers)
            {
                if (RemovedHeaders.Contains(header.Name) || connectionOptions.Contains(header.Name) ||
                    header.Name.Equals("Expect", StringComparison.OrdinalIgnoreCase) || IsProxyMetadata(header.Name))
                    continue;
                if (!message.Headers.TryAddWithoutValidation(header.Name, header.Value) &&
                    !content.Headers.TryAddWithoutValidation(header.Name, header.Value))
                    throw new InvalidDataException("Заголовок нельзя передать в HTTP-запросе.");
            }
            return message;
        }
        catch
        {
            message.Dispose();
            throw;
        }
    }

    /// <summary>Один раз отправляет подготовленное сообщение. Срок операции задаёт вызывающий код.</summary>
    public async Task<ReplyContent> SendAsync(HttpRequestMessage upstreamRequest, CancellationToken cancellationToken)
    {
        using var response = await _client.SendAsync(upstreamRequest, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        var (statusCode, headers) = ReadResponseHead(response);
        byte[] body = HasResponseBody(upstreamRequest.Method, statusCode)
            ? await ReadBodyAsync(response.Content, cancellationToken)
            : [];
        return new ReplyContent(statusCode, headers, body);
    }

    /// <summary>Выполняет один запрос и отменяет ожидание при отсутствии прогресса.</summary>
    public async Task<PullUpstreamReply> SendForPullAsync(HttpRequestMessage message, PullSpool spool,
        long? maximumResponseBytes, TimeSpan idleTimeout, Action? onProgress = null,
        CancellationToken cancellationToken = default)
    {
        if (message.Content is not SingleUseContent content)
            throw new InvalidOperationException("Для потокового обмена требуется одноразовое тело запроса.");

        using var deadline = new BackendIdleTimeout(idleTimeout, onProgress);
        content.OnProgress = deadline.MarkProgress;
        using var phase = CancellationTokenSource.CreateLinkedTokenSource(deadline.Token, cancellationToken);
        var token = phase.Token;
        using var response = await _client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, token);
        var (statusCode, headers) = ReadResponseHead(response);
        // Заголовки получены. Отсчитываем простой чтения тела от этой точки.
        deadline.MarkProgress();
        if (!HasResponseBody(message.Method, statusCode))
            return new PullUpstreamReply(statusCode, headers, await spool.CaptureAsync(Stream.Null, 0, token));

        var length = response.Content.Headers.ContentLength;
        // HttpResponseMessage владеет потоком ответа до завершения записи в зашифрованное хранилище.
        using var source = new ProgressReadStream(await response.Content.ReadAsStreamAsync(token), deadline.MarkProgress);
        var body = await spool.CaptureAsync(source, length, token, maximumLength: maximumResponseBytes);
        return new PullUpstreamReply(statusCode, headers, body);
    }

    private static (int StatusCode, ExchangeHeader[] Headers) ReadResponseHead(HttpResponseMessage response)
    {
        int statusCode = (int)response.StatusCode;
        if (statusCode is < 200 or > 599)
            throw new InvalidDataException("Приложение вернуло неподдерживаемый статус HTTP.");

        // NonValidated сохраняет отдельные значения, в том числе Set-Cookie с запятой в Expires.
        var received = response.Headers.NonValidated.Concat(response.Content.Headers.NonValidated)
            .SelectMany(field => field.Value, (field, value) => new ExchangeHeader(field.Key, value)).ToArray();
        var connectionOptions = CollectConnectionOptions(received);
        var headers = received.Where(header => !RemovedHeaders.Contains(header.Name) &&
            !connectionOptions.Contains(header.Name)).ToArray();
        return (statusCode, headers);
    }

    private static bool HasResponseBody(HttpMethod method, int statusCode) =>
        method != HttpMethod.Head && statusCode is not (204 or 205 or 304);

    private async Task<byte[]> ReadBodyAsync(HttpContent content, CancellationToken cancellationToken)
    {
        if (content.Headers.ContentLength > _maximumBodyBytes)
            throw new InvalidDataException("Тело ответа превышает лимит обмена.");

        await using var source = await content.ReadAsStreamAsync(cancellationToken);
        using var destination = new MemoryStream();
        var buffer = new byte[Math.Min(8192, _maximumBodyBytes)];
        while (true)
        {
            int readLimit = (int)Math.Min(buffer.Length, _maximumBodyBytes - destination.Length + 1);
            int count = await source.ReadAsync(buffer.AsMemory(0, readLimit), cancellationToken);
            if (count == 0)
                return destination.ToArray();
            if (destination.Length + count > _maximumBodyBytes)
                throw new InvalidDataException("Тело ответа превышает лимит обмена.");
            destination.Write(buffer, 0, count);
        }
    }

    private static HashSet<string> CollectConnectionOptions(IEnumerable<ExchangeHeader> headers)
    {
        var options = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in headers)
        {
            if (header is null || !IsToken(header.Name) || header.Value is null || header.Value.Any(character =>
                character != '\t' && (character < ' ' || character is '\u007f' or > '\u00ff')))
                throw new InvalidDataException("Некорректный HTTP-заголовок.");
            if (!header.Name.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                continue;
            foreach (string field in header.Value.Split(','))
            {
                string option = field.Trim(' ', '\t');
                if (option.Length == 0)
                    continue;
                if (!IsToken(option))
                    throw new InvalidDataException("Некорректный список заголовков соединения.");
                options.Add(option);
            }
        }
        return options;
    }

    private static bool IsToken(string? value) => !string.IsNullOrEmpty(value) && value.All(character =>
        char.IsAsciiLetterOrDigit(character) || character is '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or
            '-' or '.' or '^' or '_' or '`' or '|' or '~');

    private static bool IsProxyMetadata(string name) =>
        name.Equals("Forwarded", StringComparison.OrdinalIgnoreCase) ||
        name.Equals("X-Real-IP", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase);

    private sealed class SingleUseContent(Stream body, long length) : HttpContent
    {
        private int _started;
        public Action? OnProgress { get; set; }

        protected override bool TryComputeLength(out long contentLength)
        {
            contentLength = length;
            return true;
        }

        protected override Task SerializeToStreamAsync(Stream destination, TransportContext? context) =>
            SerializeToStreamAsync(destination, context, CancellationToken.None);

        protected override async Task SerializeToStreamAsync(Stream destination, TransportContext? context,
            CancellationToken cancellationToken)
        {
            // После начала отправки поток не перематывается: получатель уже мог выполнить запрос.
            if (Interlocked.Exchange(ref _started, 1) != 0)
                throw new InvalidOperationException("Тело запроса уже было отправлено или его отправка началась.");
            if (OnProgress is not { } progress)
            {
                await body.CopyToAsync(destination, 64 * 1024, cancellationToken);
                return;
            }

            const int chunkBytes = 64 * 1024;
            byte[] buffer = ArrayPool<byte>.Shared.Rent(chunkBytes);
            try
            {
                int count;
                while ((count = await body.ReadAsync(buffer.AsMemory(0, chunkBytes), cancellationToken)) != 0)
                {
                    // Чтение из spool ещё не означает передачу. Сдвигаем таймер после записи в HTTP-поток.
                    await destination.WriteAsync(buffer.AsMemory(0, count), cancellationToken);
                    progress();
                }
            }
            finally { ArrayPool<byte>.Shared.Return(buffer, clearArray: true); }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                body.Dispose();
            base.Dispose(disposing);
        }
    }

    private sealed class BackendIdleTimeout(TimeSpan interval, Action? onProgress) : IDisposable
    {
        private readonly CancellationTokenSource cancellation = new(interval);
        private readonly object gate = new();
        private long lastProgressNotice = Stopwatch.GetTimestamp();
        private bool disposed;

        public CancellationToken Token => cancellation.Token;

        public void MarkProgress()
        {
            lock (gate)
            {
                if (disposed || cancellation.IsCancellationRequested)
                    return;
                cancellation.CancelAfter(interval);
                long now = Stopwatch.GetTimestamp();
                if (onProgress is not null && Stopwatch.GetElapsedTime(lastProgressNotice, now) >= TimeSpan.FromSeconds(1))
                {
                    // Продлеваем запись передачи по фактическому прогрессу, но не пересчитываем
                    // сроки всего реестра при каждой маленькой порции ответа.
                    lastProgressNotice = now;
                    onProgress();
                }
            }
        }

        public void Dispose()
        {
            lock (gate)
            {
                // Запись запроса может завершиться после раннего HTTP-ответа. Поздний callback
                // не должен обращаться к уже освобождённому таймеру.
                disposed = true;
                cancellation.Dispose();
            }
        }
    }

    private sealed class ProgressReadStream(Stream source, Action progress) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => Observe(source.Read(buffer, offset, count));
        public override int Read(Span<byte> buffer) => Observe(source.Read(buffer));
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            Observe(await source.ReadAsync(buffer, cancellationToken));

        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        private int Observe(int count)
        {
            if (count > 0)
                progress();
            return count;
        }
    }

    public void Dispose() => _client.Dispose();
}

internal sealed record PullUpstreamReply(int StatusCode, ExchangeHeader[] Headers, PullSpoolBlob Body);
