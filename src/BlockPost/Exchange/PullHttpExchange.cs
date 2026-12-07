using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;

namespace BlockPost.Exchange;

public sealed class PullExchangeResult : IDisposable
{
    private readonly byte[]? inline;
    private readonly PullSpoolBlob? blob;

    internal PullExchangeResult(int statusCode, ExchangeHeader[] headers, bool verified, byte[]? inline, PullSpoolBlob? blob = null)
    {
        StatusCode = statusCode;
        Headers = headers;
        Verified = verified;
        this.inline = inline;
        this.blob = blob;
    }

    public int StatusCode { get; }
    public ExchangeHeader[] Headers { get; }
    public bool Verified { get; }
    public long Length => blob?.Length ?? inline!.Length;
    public Stream OpenRead() => blob?.OpenRead() ?? new MemoryStream(inline!, writable: false);
    public void Dispose()
    {
        blob?.Dispose();
        if (inline is not null)
            CryptographicOperations.ZeroMemory(inline);
    }
}

public interface IPullDatagramExchange : IAsyncDisposable
{
    bool ReceivedReplyProgress => false;
    bool SupportsUploadWindow => false;
    Task<byte[]> ExchangeAsync(byte[] frame, CancellationToken cancellationToken);
    Task<byte[]> ExchangeAsync(byte[] frame, CancellationToken cancellationToken, Action observeProgress) =>
        ExchangeAsync(frame, cancellationToken);
    Task ExchangeUploadWindowAsync(IReadOnlyList<byte[]> frames, Action<int, byte[]> onReply,
        Action observeProgress, CancellationToken token) => throw new NotSupportedException();
}

public sealed class PullHttpExchange : IDisposable
{
    private const int ConfirmedPartsPerTransportSample = 8;
    private static readonly TimeSpan MaximumAttemptTime = TimeSpan.FromSeconds(3);
    private readonly Uri endpoint;
    private readonly byte[] signingSpki;
    private readonly string peerSigningKeyId;
    private readonly byte[] encryptionSpki;
    private readonly string role;
    private readonly int maximumEnvelopeBytes;
    private readonly long lifetimeSeconds;
    private readonly TimeSpan timeout;
    private readonly Func<string, int, string, byte[], IPullDatagramExchange>? openDatagram;
    private readonly ExchangeProtocol control;
    private readonly HttpClient http;

    public PullHttpExchange(Uri endpoint, ReadOnlySpan<byte> signingSpki, ReadOnlySpan<byte> encryptionSpki,
        string role, int maximumEnvelopeBytes, TimeSpan lifetime, TimeSpan timeout, bool allowHttp = false,
        Func<string, int, string, byte[], IPullDatagramExchange>? openDatagram = null,
        bool ipv4Only = false)
        : this(endpoint, signingSpki, encryptionSpki, role, maximumEnvelopeBytes, lifetime, timeout, allowHttp,
            openDatagram, ipv4Only, null)
    {
    }

    public PullHttpExchange(Uri endpoint, ReadOnlySpan<byte> signingSpki, ReadOnlySpan<byte> encryptionSpki,
        string role, int maximumEnvelopeBytes, TimeSpan lifetime, TimeSpan timeout, bool allowHttp,
        Func<string, int, string, byte[], IPullDatagramExchange>? openDatagram, bool ipv4Only, int? gatewayConnectPort)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        if (!endpoint.IsAbsoluteUri || endpoint.UserInfo.Length != 0 || endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0 ||
            endpoint.AbsolutePath is not ("/blockpost/v1/exchange" or "/zvk") ||
            endpoint.Scheme != "https" && !((allowHttp || gatewayConnectPort.HasValue) && endpoint.Scheme == "http"))
            throw new ArgumentException("Требуется адрес защищённого обмена BlockPost.", nameof(endpoint));
        if (role is not (ExchangeProtocol.ClientRole or ExchangeProtocol.GatewayRole) ||
            maximumEnvelopeBytes < PullExchangeProtocol.RequiredEnvelopeBytes || lifetime.TotalSeconds is < 1 or > 3600 ||
            timeout <= TimeSpan.Zero || timeout > TimeSpan.FromHours(1))
            throw new ArgumentException("Некорректные пределы защищённой передачи BlockPost.");
        using var signing = CompactJose.ImportSignatureKey(signingSpki);
        using var encryption = CompactJose.ImportRecipientKey(encryptionSpki);
        this.endpoint = endpoint;
        this.signingSpki = signingSpki.ToArray();
        peerSigningKeyId = CompactJose.GetKeyId(signingSpki);
        this.encryptionSpki = encryptionSpki.ToArray();
        this.role = role;
        this.maximumEnvelopeBytes = maximumEnvelopeBytes;
        lifetimeSeconds = (long)lifetime.TotalSeconds;
        this.timeout = timeout;
        // QUIC несёт TCP-поток шлюза. Прикладной UDP Pull открыл бы отдельное соединение мимо него.
        this.openDatagram = role == ExchangeProtocol.GatewayRole && !gatewayConnectPort.HasValue ? openDatagram : null;
        control = PullExchangeProtocol.CreateControlProtocol(maximumEnvelopeBytes);
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false, UseCookies = false, UseProxy = false,
            AutomaticDecompression = DecompressionMethods.None, MaxResponseDrainSize = 0,
            ActivityHeadersPropagator = null,
            ConnectCallback = ipv4Only && !ExchangeHttpTransport.UsesGoTls(endpoint) ? ConnectIpv4Async : null
        };
        http = ExchangeHttpTransport.Create(endpoint, handler, ipv4Only, gatewayConnectPort);
    }

    private static async ValueTask<Stream> ConnectIpv4Async(SocketsHttpConnectionContext context,
        CancellationToken cancellationToken)
    {
        // Меняем только адрес TCP-соединения; исходное имя URI остаётся для SNI и проверки сертификата.
        var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, AddressFamily.InterNetwork,
            cancellationToken);
        SocketException? lastError = null;
        foreach (var address in addresses)
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), cancellationToken);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException error)
            {
                lastError = error;
                socket.Dispose();
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
        throw lastError ?? new SocketException((int)SocketError.HostNotFound);
    }

    public Task<PullExchangeResult> SendAsync(PullRequest request, Stream body, long? declaredLength,
        PullSpool spool, Func<ECDsa> openSigner, CancellationToken token,
        long? maximumResponseBytes = null) =>
        SendAsync(request, body, declaredLength, spool, openSigner, true, token, maximumResponseBytes);

    public Task<PullExchangeResult> SendAsync(PullRequest request, Stream body, long? declaredLength,
        PullSpool spool, ECDsa signer, CancellationToken token,
        long? maximumResponseBytes = null) =>
        SendAsync(request, body, declaredLength, spool, () => signer, false, token, maximumResponseBytes);

    public Task<PullExchangeResult> SendAsync(PullRequest request, Stream body, long? declaredLength,
        PullSpool spool, ECDsa signer, CancellationToken token, long? maximumResponseBytes,
        Func<CancellationToken, Task<CancellationToken?>>? waitForOfferRetry) =>
        SendAsync(request, body, declaredLength, spool, () => signer, false, token, maximumResponseBytes, waitForOfferRetry);

    private async Task<PullExchangeResult> SendAsync(PullRequest request, Stream body, long? declaredLength,
        PullSpool spool, Func<ECDsa> openSigner, bool ownSigner, CancellationToken token, long? maximumResponseBytes,
        Func<CancellationToken, Task<CancellationToken?>>? waitForOfferRetry = null)
    {
        if (maximumResponseBytes is < 0)
            throw new ArgumentOutOfRangeException(nameof(maximumResponseBytes));
        if (declaredLength is < 0)
            return LocalError(400, "Некорректная заявленная длина запроса BlockPost.");

        PullSpoolBlob? outgoing = null;
        byte[] inline = [];
        byte[] offerReply = [];
        byte[]? secret = null;
        string? acceptedTransferId = null;
        bool started = false;
        try
        {
            if (declaredLength <= PullSpool.PartBytes)
            {
                inline = new byte[checked((int)declaredLength!.Value)];
                await body.ReadExactlyAsync(inline, token);
                if (await body.ReadAsync(new byte[1], token) != 0)
                    throw new InvalidDataException("Фактическая длина тела отличается от заявленной.");
            }
            else if (declaredLength is null)
            {
                var prefix = new byte[PullSpool.PartBytes + 1];
                try
                {
                    int count = await body.ReadAtLeastAsync(prefix, prefix.Length, false, token);
                    if (count < prefix.Length)
                        inline = prefix.AsSpan(0, count).ToArray();
                    else
                        outgoing = await spool.CaptureAsync(new PrefixedStream(prefix, body), null, token);
                }
                finally { CryptographicOperations.ZeroMemory(prefix); }
            }
            else
                outgoing = await spool.CaptureAsync(body, declaredLength, token);

            // Объявляем большое тело только после полной записи всех зашифрованных
            // частей. До этого другой шлюз не видит манифеста и не начинает докачку.
            var manifest = outgoing?.Manifest ?? new PullManifest(ExchangeProtocol.CreateRequestId(), inline.Length,
                Convert.ToHexStringLower(SHA256.HashData(inline)));
            var requestBudget = new ResumeBudget(timeout);
            started = true;
            var (start, initialBytes, senderKeyId) = waitForOfferRetry is null
                ? await RetryAsync((cancellation, _) => OfferAsync(request, manifest, inline, openSigner, ownSigner, cancellation),
                    token, requestBudget)
                : await OfferWithQueueAsync(request, manifest, inline, openSigner, ownSigner, waitForOfferRetry, token);
            if (waitForOfferRetry is not null)
                requestBudget = new ResumeBudget(timeout);
            offerReply = initialBytes;
            secret = start.Secret;
            if (start.IntegrityNotice is { } integrityNotice)
                throw ReportedIntegrityFailure(integrityNotice, manifest.Id, senderKeyId,
                    start.Error == StatusCodes.Status400BadRequest && start is { NextPart: 0, Reply: null, UdpPort: null } &&
                    offerReply.Length == 0 && secret is { Length: 0 });
            if (start.Error != 0)
            {
                // Лимит маршрута проверяется до открытия сессии. Ошибка обработки уже открытой
                // передачи может иметь ключ: с ним подтверждаем завершение и освобождаем место.
                if (secret is not { Length: 0 or 32 } || start.UdpPort is not null ||
                    start.NextPart < 0 || start.NextPart > manifest.PartCount ||
                    secret.Length == 0 && start.NextPart != 0 || start.Reply is not null || offerReply.Length != 0)
                    throw new InvalidDataException("Некорректный отказ на манифест BlockPost.");
                if (secret.Length != 0)
                {
                    await using var rejected = new FrameTransport(this, manifest.Id, secret, senderKeyId, null);
                    await FinishAsync(rejected, requestBudget, token);
                }
                if (waitForOfferRetry is not null && secret.Length == 0 && start.Error == StatusCodes.Status503ServiceUnavailable)
                    return LocalError(start.Error, "Получатель BlockPost занят. Повторные попытки завершены.");
                return RemoteFailure(start.Error);
            }
            if (secret is not { Length: 32 } || start.UdpPort is <= 0 or > 65535 ||
                start.NextPart < 0 || start.NextPart > manifest.PartCount ||
                outgoing is null && start.NextPart != manifest.PartCount || start.Reply is not null && start.NextPart != manifest.PartCount ||
                start.Reply is null && offerReply.Length != 0)
                throw new InvalidDataException("Некорректное подтверждение манифеста BlockPost.");
            // Порт удостоверяет подпись BlockPost. Имя узла остаётся тем, которое
            // администратор настроил для исходного соединения HTTP(S).
            int? udpPort = openDatagram is null ? null : start.UdpPort;
            acceptedTransferId = manifest.Id;
            await using var transport = new FrameTransport(this, manifest.Id, secret, senderKeyId, udpPort);
            requestBudget.ConfirmRequest(start.NextPart, token);
            if (outgoing is not null)
            {
                int uploadError = await UploadAsync(transport, outgoing, start.NextPart, requestBudget, token);
                if (uploadError != 0)
                    return RemoteFailure(uploadError);
            }
            outgoing?.Dispose();
            outgoing = null;

            var (status, replyInline) = start.Reply is { } initialReply
                ? (new PullProgress(start.NextPart, initialReply), offerReply)
                : await WaitForStatusAsync(transport, manifest.PartCount, token);
            offerReply = [];
            // Готовый манифест открывает фазу скачивания. Её счётчик частей
            // начинается с нуля и продвигается только после проверки и записи данных.
            var replyBudget = new ResumeBudget(timeout);
            PullExchangeResult result;
            try
            {
                if (status.Error != 0)
                {
                    await FinishAsync(transport, replyBudget, token);
                    return RemoteFailure(status.Error);
                }
                if (status.NextPart != manifest.PartCount || status.Reply is not { } reply || reply.StatusCode is < 200 or > 599 ||
                    reply.Headers is null || reply.Manifest is null)
                    throw new InvalidDataException("Шлюз не подтвердил результат запроса.");
                if (maximumResponseBytes is long maximum && reply.Manifest.Length > maximum)
                {
                    await FinishAsync(transport, replyBudget, token);
                    return LocalError(502, "Результат запроса превышает допустимый размер ответа.");
                }
                if (reply.Manifest.Length <= PullSpool.PartBytes)
                {
                    if (replyInline.Length != reply.Manifest.Length ||
                        !string.Equals(Convert.ToHexStringLower(SHA256.HashData(replyInline)), reply.Manifest.Sha256, StringComparison.Ordinal))
                        throw new PeerIntegrityException();
                    replyBudget.ConfirmReply(reply.Manifest.PartCount, token);
                    result = new(reply.StatusCode, reply.Headers, true, replyInline);
                    replyInline = [];
                }
                else
                {
                    if (replyInline.Length != 0)
                        throw new InvalidDataException("Крупный ответ должен передаваться частями.");
                    using var incoming = spool.BeginReceive(reply.Manifest);
                    for (long index = 0; index < reply.Manifest.PartCount; index++)
                    {
                        var (partStatus, bytes) = await CommandAsync(transport, new(PullExchangeProtocol.FetchPart, index), [], token, replyBudget,
                            replyPartLength: reply.Manifest.GetPartLength(index));
                        try
                        {
                            if (partStatus.Processing || partStatus.Error != 0 || partStatus.NextPart != index || partStatus.Reply is not null)
                                throw new InvalidDataException("Шлюз не подтвердил запрошенную часть ответа.");
                            using var storageWindow = StartWait(token, replyBudget.Remaining(token));
                            try { await incoming.AppendAsync(bytes, storageWindow.Token); }
                            catch (InvalidDataException error) { throw new PeerIntegrityException(error); }
                            replyBudget.ConfirmReply(incoming.NextPart, token);
                        }
                        finally { CryptographicOperations.ZeroMemory(bytes); }
                    }
                    PullSpoolBlob verifiedReply;
                    try { verifiedReply = incoming.Complete(); }
                    catch (InvalidDataException error) { throw new PeerIntegrityException(error); }
                    result = new(reply.StatusCode, reply.Headers, true, null, verifiedReply);
                }
            }
            finally { CryptographicOperations.ZeroMemory(replyInline); }

            try
            {
                await FinishAsync(transport, replyBudget, token);
                return result;
            }
            catch
            {
                result.Dispose();
                throw;
            }
        }
        catch (PullQuotaException) when (!started) { return LocalError(503, "Исчерпана квота временного хранилища BlockPost."); }
        catch (PullLimitException) when (!started) { return LocalError(413, "Тело запроса превышает лимит передачи BlockPost."); }
        catch (PeerIntegrityException error)
        {
            if (error.NotifyPeer && acceptedTransferId is not null && secret is not null && role == ExchangeProtocol.GatewayRole)
                TryNotifyPeer(acceptedTransferId, secret, openSigner, ownSigner);
            return LocalError(502, "Integrity check failed — possible interception.");
        }
        catch (HttpRequestException error) when (error.HttpRequestError == HttpRequestError.SecureConnectionError)
        {
            return LocalError(502, "TLS connection could not be verified.");
        }
        catch (Exception error) when ((started || error is not BadHttpRequestException) &&
            (IsExchangeFailure(error) || error is OperationCanceledException && !token.IsCancellationRequested))
        {
            return LocalError(502, "Результат запроса неизвестен.");
        }
        finally
        {
            outgoing?.Dispose();
            CryptographicOperations.ZeroMemory(inline);
            CryptographicOperations.ZeroMemory(offerReply);
            if (secret is not null)
                CryptographicOperations.ZeroMemory(secret);
        }
    }

    private async Task<(PullProgress Progress, byte[] Bytes)> WaitForStatusAsync(FrameTransport transport,
        long expectedNextPart, CancellationToken token)
    {
        var started = Stopwatch.GetTimestamp();
        var deadline = PullExchangeProtocol.ProcessingDeadline;
        using var phase = StartWait(token, deadline);
        var command = new PullCommand(PullExchangeProtocol.Status);
        while (Stopwatch.GetElapsedTime(started) < deadline)
        {
            long pollStarted = Stopwatch.GetTimestamp();
            // Обрыв при опросе тратит отдельные транспортные попытки. Только
            // проверенный Processing позволяет начать следующий опрос с новым бюджетом.
            var silenceBudget = new ResumeBudget(timeout);
            var (status, bytes) = await CommandAsync(transport, command, [], phase.Token, silenceBudget);
            var remaining = deadline - Stopwatch.GetElapsedTime(started);
            if (remaining > TimeSpan.Zero && !phase.IsCancellationRequested && !status.Processing)
                return (status, bytes);

            CryptographicOperations.ZeroMemory(bytes);
            phase.Token.ThrowIfCancellationRequested();
            if (remaining <= TimeSpan.Zero)
                break;
            if (status.NextPart != expectedNextPart || status.Reply is not null || status.Error != 0 || bytes.Length != 0)
                throw new InvalidDataException("Некорректный статус обработки BlockPost.");

            var delay = PullExchangeProtocol.ProcessingPollInterval - Stopwatch.GetElapsedTime(pollStarted);
            if (delay > TimeSpan.Zero)
                await Task.Delay(Min(remaining, delay), phase.Token);
        }

        throw new OperationCanceledException("Истекло время ожидания результата BlockPost.", phase.Token);
    }

    private async Task FinishAsync(FrameTransport transport, ResumeBudget retryBudget, CancellationToken token)
    {
        try
        {
            // Сервер закрывает UDP-сеанс при Complete, поэтому подтверждение очистки идёт по HTTP(S).
            var (_, bytes) = await CommandAsync(transport, new(PullExchangeProtocol.Complete), [], token, retryBudget, retry: false);
            CryptographicOperations.ZeroMemory(bytes);
        }
        catch (Exception error) when (error is not PeerIntegrityException &&
            error is not HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } &&
            (IsExchangeFailure(error) || error is OperationCanceledException))
        {
            // После получения результата потеря подтверждения означает лишь очистку по сроку передачи.
        }
    }

    private async Task<(PullStart Start, byte[] Bytes, string SenderKeyId)> OfferWithQueueAsync(PullRequest request,
        PullManifest manifest, byte[] inline, Func<ECDsa> openSigner, bool ownSigner,
        Func<CancellationToken, Task<CancellationToken?>> waitForOfferRetry, CancellationToken token)
    {
        bool inlineOffer = manifest.Length <= PullSpool.PartBytes;
        CancellationToken? retryDeadline = null;
        while (true)
        {
            using var deferred = retryDeadline is { } deadline
                ? CancellationTokenSource.CreateLinkedTokenSource(token, deadline) : null;
            var offerToken = deferred?.Token ?? token;
            (PullStart Start, byte[] Bytes, string SenderKeyId) offer;
            if (inlineOffer)
            {
                // Малое предложение уже содержит тело и может вызвать SOAP. Сохраняем
                // короткие повторы с тем же ID, но не откладываем неоднозначный сбой в очередь.
                offer = await RetryAsync((cancellation, _) =>
                    OfferAsync(request, manifest, inline, openSigner, ownSigner, cancellation),
                    offerToken, new ResumeBudget(timeout));
            }
            else
            {
                // До первой части большое предложение не может вызвать SOAP.
                // Повтор с прежним манифестом открывает или продолжает ту же передачу.
                using var attempt = StartWait(offerToken, Min(timeout, MaximumAttemptTime));
                try
                {
                    offer = await OfferAsync(request, manifest, inline, openSigner, ownSigner, attempt.Token);
                }
                catch (Exception error) when (!offerToken.IsCancellationRequested && IsTransientTransportFailure(error))
                {
                    retryDeadline = await waitForOfferRetry(token);
                    token.ThrowIfCancellationRequested();
                    if (retryDeadline is null)
                        throw;
                    continue;
                }
            }
            // OfferAsync проверил подпись и привязку ответа к предложению. Только
            // эта форма 503 гарантирует, что шлюз отказал до открытия сессии.
            if (offer.Start is not { Error: StatusCodes.Status503ServiceUnavailable, Secret.Length: 0, NextPart: 0,
                    Reply: null, UdpPort: null, IntegrityNotice: null } || offer.Bytes.Length != 0)
                return offer;
            retryDeadline = await waitForOfferRetry(token);
            token.ThrowIfCancellationRequested();
            if (retryDeadline is null)
                return offer;
        }
    }

    private async Task<(PullStart Start, byte[] Bytes, string SenderKeyId)> OfferAsync(PullRequest request, PullManifest manifest, byte[] inline,
        Func<ECDsa> openSigner, bool ownSigner, CancellationToken token)
    {
        string id = ExchangeProtocol.CreateRequestId();
        byte[] replyKey = ExchangeProtocol.CreateReplyKey();
        byte[] packed = PullExchangeProtocol.Pack(manifest, inline);
        try
        {
            string jws;
            string senderKeyId;
            var sender = openSigner();
            try
            {
                using var recipient = CompactJose.ImportRecipientKey(encryptionSpki);
                long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                senderKeyId = CompactJose.GetKeyId(sender.ExportSubjectPublicKeyInfo());
                jws = control.SealRequest(new(request.Origin, request.Target, request.Method, request.Headers, packed, replyKey), role,
                    id, now, now + lifetimeSeconds, sender, senderKeyId,
                    recipient, CompactJose.GetKeyId(encryptionSpki));
            }
            finally
            {
                if (ownSigner)
                    sender.Dispose();
            }
            byte[] response = await PostAsync(PullExchangeProtocol.OfferMediaType, Encoding.ASCII.GetBytes(jws), maximumEnvelopeBytes, token);
            using var signer = CompactJose.ImportSignatureKey(signingSpki);
            ReplyContent reply;
            try
            {
                reply = control.OpenReply(Encoding.ASCII.GetString(response), id, jws, replyKey, signer, peerSigningKeyId);
            }
            catch (Exception error) when (error is CryptographicException or FormatException or JsonException)
            {
                throw new PeerIntegrityException(error);
            }
            try
            {
                token.ThrowIfCancellationRequested();
                if (reply.StatusCode != 200)
                    throw new InvalidDataException("Шлюз отклонил манифест BlockPost.");
                var start = PullExchangeProtocol.Unpack<PullStart>(reply.Body, out byte[] bytes);
                return (start, bytes, senderKeyId);
            }
            finally { CryptographicOperations.ZeroMemory(reply.Body); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(packed);
            CryptographicOperations.ZeroMemory(replyKey);
        }
    }

    private async Task<int> UploadAsync(FrameTransport transport, PullSpoolBlob outgoing, long firstPart,
        ResumeBudget budget, CancellationToken token)
    {
        long totalParts = outgoing.Manifest.PartCount;
        for (long first = firstPart; first < totalParts;)
        {
            int count = (int)Math.Min(PullExchangeProtocol.UploadWindowSize, totalParts - first);
            byte[][] parts;
            using (var storageWindow = StartWait(token, budget.Remaining(token)))
            {
                var reads = new Task<byte[]>[count];
                for (int i = 0; i < count; i++)
                    reads[i] = outgoing.ReadPartAsync(first + i, storageWindow.Token);
                try { parts = await Task.WhenAll(reads); }
                catch
                {
                    foreach (var read in reads)
                        if (read.IsCompletedSuccessfully)
                            CryptographicOperations.ZeroMemory(read.Result);
                    throw;
                }
            }
            try
            {
                if (count == PullExchangeProtocol.UploadWindowSize && role == ExchangeProtocol.GatewayRole &&
                    !transport.UsesUdp && transport.UseHttpSlices &&
                    await TryEnableUploadWindowAsync(transport, first, budget, token, overHttp: true))
                {
                    int error = await UploadHttpWindowAsync(transport, first, parts, budget, token);
                    if (error != 0)
                        return error;
                }
                else if (first >= 3 && count == PullExchangeProtocol.UploadWindowSize && transport.CanUseUploadWindow(first, totalParts) &&
                    await TryEnableUploadWindowAsync(transport, first, budget, token))
                {
                    int error = await UploadWindowAsync(transport, first, parts, budget, token);
                    if (error != 0)
                        return error;
                }
                else
                {
                    for (int i = 0; i < count; i++)
                    {
                        long index = first + i;
                        byte[] part = parts[i];
                        bool transportSample = transport.StartTransportSample(index, totalParts);
                        bool usedUdp = transport.UsesUdp;
                        int failures = transport.TransportFailures;
                        long started = Stopwatch.GetTimestamp();
                        var (progress, bytes) = await CommandAsync(transport,
                            new(PullExchangeProtocol.StorePart, index), part, token, budget);
                        int error = ConfirmUploadedPart(progress, bytes, index, budget, token);
                        if (error != 0)
                            return error;
                        transport.ObserveUpload(part.Length, Stopwatch.GetElapsedTime(started), usedUdp, failures, transportSample);
                    }
                }
            }
            finally
            {
                foreach (byte[] part in parts)
                    CryptographicOperations.ZeroMemory(part);
            }
            first += count;
        }
        return 0;
    }

    private static int ConfirmUploadedPart(PullProgress progress, byte[] data, long index, ResumeBudget budget,
        CancellationToken token)
    {
        try
        {
            if (progress.Processing || progress.Reply is not null || progress.UploadWindow is not null || data.Length != 0)
                throw new InvalidDataException("Некорректное подтверждение части BlockPost.");
            if (progress.Error != 0)
                return progress.Error;
            if (progress.NextPart != index + 1)
                throw new InvalidDataException("Шлюз подтвердил другой номер части.");
            budget.ConfirmRequest(progress.NextPart, token);
            return 0;
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    private static async Task<bool> TryEnableUploadWindowAsync(FrameTransport transport, long first,
        ResumeBudget budget, CancellationToken token, bool overHttp = false)
    {
        if ((overHttp ? transport.HttpWindowAvailable : transport.WindowAvailable) is { } available)
            return available;
        if (!overHttp && !transport.SupportsDatagramWindow)
            return false;
        // Обычное окно KCP предполагает порядок доставки. HTTP требует отдельного
        // подтверждения возможности принять префикс следующей части.
        string operation = overHttp ? PullExchangeProtocol.UploadHttpWindow : PullExchangeProtocol.UploadWindow;
        byte[] request = SealCommand(transport, new(operation), []);
        using var attempt = StartWait(token, Min(budget.Remaining(token), budget.AttemptIdleTime));
        try
        {
            var (progress, bytes) = await ExchangeFrameAsync(transport, request, forceHttp: true, attempt.Token);
            try
            {
                if (progress.Processing || progress.Reply is not null || progress.NextOffset is not null ||
                    bytes.Length != 0 || progress.NextPart != first)
                    throw new InvalidDataException("Некорректный ответ на запрос окна BlockPost.");
                if (progress.Error == StatusCodes.Status400BadRequest && progress.UploadWindow is null)
                    return SetAvailable(false);
                if (progress.Error != 0 || progress.UploadWindow != PullExchangeProtocol.UploadWindowSize)
                    throw new InvalidDataException("Шлюз не подтвердил окно передачи BlockPost.");
                return SetAvailable(true);
            }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        catch (Exception error) when (!token.IsCancellationRequested && IsTransientTransportFailure(error))
        {
            return SetAvailable(false);
        }

        bool SetAvailable(bool value)
        {
            if (overHttp)
                transport.HttpWindowAvailable = value;
            else
                transport.WindowAvailable = value;
            return value;
        }
    }

    private async Task<int> UploadWindowAsync(FrameTransport transport, long first, byte[][] parts,
        ResumeBudget budget, CancellationToken token)
    {
        byte[][] frames = new byte[parts.Length][];
        for (int i = 0; i < parts.Length; i++)
            frames[i] = SealCommand(transport, new(PullExchangeProtocol.StorePart, first + i), parts[i]);
        int confirmed = 0;
        int failures = transport.TransportFailures;
        long lastConfirmed = Stopwatch.GetTimestamp();
        using var attempt = StartWait(token, budget.BeginAttempt(token));
        try
        {
            await transport.ExchangeUploadWindowAsync(frames, (index, response) =>
            {
                if (index != confirmed)
                    throw new InvalidDataException("Нарушен порядок подтверждений KCP BlockPost.");
                var (progress, data) = DecodeFrame(transport, frames[index], response, attempt.Token);
                int error = ConfirmUploadedPart(progress, data, first + index, budget, token);
                if (error != 0)
                    throw new UploadWindowRejectedException(error);
                confirmed++;
                // Части в окне перекрываются по времени. Считаем отрезки между
                // подтверждениями, чтобы не учитывать общее время дважды.
                long now = Stopwatch.GetTimestamp();
                transport.ObserveUpload(parts[index].Length, Stopwatch.GetElapsedTime(lastConfirmed, now),
                    usedUdp: true, failures, transportSample: false);
                lastConfirmed = now;
            }, () => ObserveAttemptProgress(attempt, budget), attempt.Token);
            if (confirmed != parts.Length)
                throw new IOException("Окно KCP завершилось без подтверждения всех частей.");
            return 0;
        }
        catch (UploadWindowRejectedException error) { return error.StatusCode; }
        catch (CryptographicException error) when (error is not PeerIntegrityException)
        {
            throw new PeerIntegrityException(error);
        }
        catch (Exception error) when (!token.IsCancellationRequested && budget.HasAttemptLeft && IsTransientTransportFailure(error))
        {
            // Получатель мог записать часть из окна, даже если её ACK не дошёл.
            // Перед повтором сверяем отдельно каждый ещё не подтверждённый хеш.
            transport.FallBackFromUploadWindow();
            await Task.Delay(budget.DelayBeforeRetry(token), token);
            for (; confirmed < parts.Length; confirmed++)
            {
                long index = first + confirmed;
                var (progress, data) = await CommandAsync(transport, new(PullExchangeProtocol.StorePart, index),
                    parts[confirmed], token, budget, reconcileWindow: true);
                int status = ConfirmUploadedPart(progress, data, index, budget, token);
                if (status != 0)
                    return status;
            }
            return 0;
        }
    }

    private async Task<int> UploadHttpWindowAsync(FrameTransport transport, long first, byte[][] parts,
        ResumeBudget budget, CancellationToken token)
    {
        using var current = new HttpPartSlices(first, parts[0]);
        using var next = new HttpPartSlices(first + 1, parts[1]);
        using var attempt = StartWait(token, budget.BeginAttempt(token));
        // У обеих частей одно окно бездействия. Только вторая ждёт подтверждения
        // первой перед последней порцией, чтобы сохранение осталось последовательным.
        bool useKcp = transport.PrefersHybridUdp && parts[1].Length > transport.HttpSliceBytes;
        int failuresBefore = transport.TransportFailures;
        long started = Stopwatch.GetTimestamp();
        var firstSend = SendAsync(first, current, useKcp: useKcp);
        var secondSend = SendAsync(first + 1, next, firstSend);
        var failures = await Task.WhenAll(firstSend, secondSend);
        token.ThrowIfCancellationRequested();
        var failure = failures.FirstOrDefault(error => error is CryptographicException) ??
            failures.FirstOrDefault(IsTerminalFailure) ??
            failures.FirstOrDefault(error => error is not null and not OperationCanceledException) ??
            failures.FirstOrDefault(error => error is not null);
        if (failure is null)
        {
            // Измеряем пару от запуска до записи обеих частей. Если первая
            // завершилась на другом транспорте после сбоя, замер непригоден.
            if (failuresBefore == transport.TransportFailures)
                transport.ObserveHttpUploadWindow(useKcp, parts[0].Length + parts[1].Length,
                    Stopwatch.GetElapsedTime(started));
            // Размер подбирается в каждой полосе отдельно. Следующее окно
            // начинается с размера, который подтвердили обе полосы.
            transport.RememberHttpSliceSize(useKcp ? next.WindowSliceBytes :
                Math.Min(current.WindowSliceBytes, next.WindowSliceBytes));
            return 0;
        }
        if (failure is UploadWindowRejectedException rejected &&
            (rejected.StatusCode != StatusCodes.Status409Conflict || !budget.HasAttemptLeft))
            return rejected.StatusCode;
        if (IsTerminalFailure(failure) || !budget.HasAttemptLeft)
            ExceptionDispatchInfo.Throw(failure);

        // Обе отправки завершены или отменены. Сверяем точный хеш перед повтором,
        // а частично принятую часть продолжаем с подтверждённого смещения.
        // После восстановления пары снова пробуем согласованное окно.
        if (useKcp && failures[0] is not null)
            transport.StopHybridUdp();
        if (IsTransientTransportFailure(failure))
            transport.RecordSlowHttpPart(alreadySegmented: true);
        await Task.Delay(budget.DelayBeforeRetry(token), token);
        for (int i = failures[0] is null ? 1 : 0; i < parts.Length; i++)
        {
            long index = first + i;
            var (progress, data) = await CommandAsync(transport, new(PullExchangeProtocol.StorePart, index),
                parts[i], token, budget, reconcileWindow: true, preparedSlices: i == 0 ? current : next);
            int error = ConfirmUploadedPart(progress, data, index, budget, token);
            if (error != 0)
                return error;
        }
        return 0;

        static bool IsTerminalFailure(Exception? error) => error is not null &&
            error is not UploadWindowRejectedException { StatusCode: StatusCodes.Status409Conflict } &&
            !IsTransientTransportFailure(error);

        async Task<Exception?> SendAsync(long index, HttpPartSlices slices, Task<Exception?>? predecessor = null,
            bool useKcp = false)
        {
            try
            {
                var (progress, bytes) = useKcp ? await SendCurrentOverKcpAsync() :
                    await SendHttpSlicesAsync(slices, predecessor);
                int error = ConfirmUploadedPart(progress, bytes, index, budget, token);
                if (error != 0)
                    throw new UploadWindowRejectedException(error);
                return null;
            }
            catch (Exception error) when (error is OperationCanceledException or UploadWindowRejectedException || IsExchangeFailure(error))
            {
                await attempt.CancelAsync();
                return error;
            }
        }

        async Task<(PullProgress Progress, byte[] Bytes)> SendCurrentOverKcpAsync()
        {
            using var udpAttempt = StartWait(attempt.Token, budget.AttemptIdleTime);
            byte[] frame = SealCommand(transport, new(PullExchangeProtocol.StorePart, first), parts[0]);
            try
            {
                return await ExchangeFrameAsync(transport, frame, forceHttp: false, udpAttempt.Token, () =>
                {
                    // Подтверждения TCP продлевают только общее окно.
                    // Подтверждения KCP продлевают оба срока.
                    ObserveAttemptProgress(udpAttempt, budget);
                    ObserveAttemptProgress(attempt, budget);
                }, forceUdp: true);
            }
            catch (Exception error) when (!attempt.IsCancellationRequested && IsTransientTransportFailure(error))
            {
                // UDP уже завершён. TCP-полоса продолжает отправлять префикс
                // следующей части, пока мы сверяем и при необходимости докачиваем текущую.
                transport.StopHybridUdp();
                var status = await ProbeStoredPartAsync(transport, first, current.Digest, attempt.Token,
                    reconcileWindow: true);
                if (status.Error != 0 || status.NextPart == first + 1)
                    return (status, []);

                var result = await SendHttpSlicesAsync(current);
                if (result.Progress.Error != StatusCodes.Status409Conflict)
                    return result;
                // Поздняя запись UDP могла опередить первую порцию TCP.
                // Конфликт сам по себе не подтверждает запись с нужным хешем.
                CryptographicOperations.ZeroMemory(result.Bytes);
                status = await ProbeStoredPartAsync(transport, first, current.Digest, attempt.Token,
                    reconcileWindow: true);
                return status.Error == 0 && status.NextPart == first + 1 ? (status, []) : (result.Progress, []);
            }
        }

        async Task<(PullProgress Progress, byte[] Bytes)> SendHttpSlicesAsync(HttpPartSlices slices,
            Task<Exception?>? predecessor = null) =>
            await slices.ExchangeAsync(transport, () => ObserveAttemptProgress(attempt, budget),
                attempt.Token, budget.AttemptIdleTime, predecessor) ??
            throw new InvalidDataException("Шлюз не подтвердил порцию окна HTTP BlockPost.");
    }

    private async Task<(PullProgress Progress, byte[] Bytes)> CommandAsync(FrameTransport transport, PullCommand command,
        byte[] bytes, CancellationToken token, ResumeBudget retryBudget, bool retry = true, int? replyPartLength = null,
        bool reconcileWindow = false, HttpPartSlices? preparedSlices = null)
    {
        // Один шифрокадр на команду позволяет KCP продолжить передачу сегментов
        // даже после тайм-аута и промежуточной попытки через HTTP(S).
        byte[] frame = SealCommand(transport, command, bytes);
        using var ownedSlices = preparedSlices is not null ? null : command.Operation == PullExchangeProtocol.StorePart
            ? new HttpPartSlices(command.Part, bytes)
            : replyPartLength is { } length ? new HttpPartSlices(command.Part, length) : null;
        var slices = preparedSlices ?? ownedSlices;
        bool storeAttempted = reconcileWindow;
        bool windowProbeNeeded = reconcileWindow;
        return await RetryAsync(async (cancellation, observeProgress) =>
        {
            if (storeAttempted && (!transport.UsesUdp || windowProbeNeeded) && transport.SupportsPartStatus)
            {
                // Статус окна следует за выбранным транспортом, чтобы недоступный
                // HTTPS не блокировал KCP. Если часть ещё не принята, повтор по KCP
                // продолжит тот же кадр, сохранив накопленные сегменты.
                var progress = await ProbeStoredPartAsync(transport, command.Part, slices!.Digest, cancellation, reconcileWindow);
                if (progress.Error == StatusCodes.Status400BadRequest)
                {
                    // Обычный HTTP 400 не подтверждает несовместимость.
                    if (reconcileWindow)
                        throw new InvalidDataException("Шлюз перестал подтверждать части окна BlockPost.");
                    transport.SupportsPartStatus = false;
                }
                else if (progress.Error != 0 || progress.NextPart == command.Part + 1)
                {
                    return (progress, []);
                }
                windowProbeNeeded = false;
            }
            storeAttempted = command.Operation == PullExchangeProtocol.StorePart;
            if (slices is not null && !transport.UsesUdp)
            {
                bool segmented = transport.UseHttpSlices;
                try
                {
                    if (segmented && await slices.ExchangeAsync(transport, observeProgress, cancellation) is { } result)
                    {
                        // Пока шёл запрос статуса, целая часть могла успеть
                        // записаться по KCP. Сам 409 этого не доказывает.
                        if (storeAttempted && transport.SupportsPartStatus &&
                            result.Progress.Error == StatusCodes.Status409Conflict)
                            return await ReconcileConflictAsync(result, cancellation);
                        return result;
                    }
                    var whole = await ExchangeFrameAsync(transport, frame, forceHttp: true, cancellation);
                    return reconcileWindow
                        ? await ReconcileConflictAsync(whole, cancellation)
                        : whole;
                }
                catch (Exception error) when (!token.IsCancellationRequested && IsTransientTransportFailure(error))
                {
                    transport.RecordSlowHttpPart(segmented);
                    throw;
                }
            }
            // Ответ Status может содержать заголовки и целое тело. Он может
            // оказаться длиннее предела одного сообщения KCP даже при допустимом HTTP-кадре.
            bool forceHttp = command.Operation is PullExchangeProtocol.Status or PullExchangeProtocol.Complete;
            var resultFromFrame = await ExchangeFrameAsync(transport, frame, forceHttp,
                cancellation, observeProgress);
            return reconcileWindow
                ? await ReconcileConflictAsync(resultFromFrame, cancellation)
                : resultFromFrame;
        }, token, retryBudget, retry, transport);

        async Task<(PullProgress Progress, byte[] Bytes)> ReconcileConflictAsync(
            (PullProgress Progress, byte[] Bytes) result, CancellationToken cancellation)
        {
            if (result.Progress.Error != StatusCodes.Status409Conflict)
                return result;
            windowProbeNeeded = reconcileWindow;
            CryptographicOperations.ZeroMemory(result.Bytes);
            var status = await ProbeStoredPartAsync(transport, command.Part, slices!.Digest, cancellation, reconcileWindow);
            return status.Error == 0 && status.NextPart == command.Part + 1 ? (status, []) : (result.Progress, []);
        }
    }

    private static async Task<PullProgress> ProbeStoredPartAsync(FrameTransport transport, long part, string digest,
        CancellationToken token, bool reconcileWindow = false)
    {
        byte[] frame = SealCommand(transport, new(PullExchangeProtocol.PartStatus, part) { PartSha256 = digest }, []);
        var (progress, data) = await ExchangeFrameAsync(transport, frame, forceHttp: !reconcileWindow, token);
        try
        {
            long maximumNext = part + (reconcileWindow ? PullExchangeProtocol.UploadWindowSize : 1);
            if (data.Length != 0 || progress.Processing || progress.Reply is not null || progress.NextOffset is not null ||
                progress.UploadWindow is not null || progress.Error == 0 &&
                (progress.NextPart < part || progress.NextPart > maximumNext))
                throw new InvalidDataException("Некорректный статус записанной части BlockPost.");
            return progress.Error == 0 && progress.NextPart > part + 1 ? progress with { NextPart = part + 1 } : progress;
        }
        finally { CryptographicOperations.ZeroMemory(data); }
    }

    private static byte[] SealCommand(FrameTransport transport, PullCommand command, ReadOnlySpan<byte> bytes)
    {
        byte[] packed = PullExchangeProtocol.Pack(command, bytes);
        try { return PullExchangeProtocol.SealFrame(transport.Id, transport.Secret, packed); }
        finally { CryptographicOperations.ZeroMemory(packed); }
    }

    private static async Task<(PullProgress Progress, byte[] Bytes)> ExchangeFrameAsync(FrameTransport transport,
        byte[] frame, bool forceHttp, CancellationToken token, Action? observeProgress = null, bool forceUdp = false)
    {
        byte[] response;
        try
        {
            response = await transport.ExchangeAsync(frame, forceHttp, token, observeProgress, forceUdp);
        }
        catch (CryptographicException error)
        {
            throw new PeerIntegrityException(error);
        }
        return DecodeFrame(transport, frame, response, token);
    }

    private static (PullProgress Progress, byte[] Bytes) DecodeFrame(FrameTransport transport, byte[] frame,
        byte[] response, CancellationToken token)
    {
        byte[] plain;
        try
        {
            plain = PullExchangeProtocol.OpenFrame(transport.Id, transport.Secret, response, PullExchangeProtocol.ReadNonce(frame));
        }
        catch (CryptographicException error)
        {
            // Не переходим на другой транспорт при подмене ответа. Потеря
            // пакетов попадает в RetryAsync отдельно и не даёт этот диагноз.
            throw new PeerIntegrityException(error);
        }
        try
        {
            token.ThrowIfCancellationRequested();
            var progress = PullExchangeProtocol.Unpack<PullProgress>(plain, out var payload);
            if (progress.IntegrityNotice is { } notice)
            {
                bool validShape = !progress.Processing && progress.Reply is null && payload.Length == 0 &&
                    progress.Error == StatusCodes.Status400BadRequest;
                CryptographicOperations.ZeroMemory(payload);
                throw transport.ReportedIntegrityFailure(notice, validShape);
            }
            return (progress, payload);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private PeerIntegrityException ReportedIntegrityFailure(string notice, string transferId, string senderKeyId, bool validShape)
    {
        try
        {
            if (!validShape)
                throw new InvalidDataException("Некорректная форма уведомления BlockPost.");
            using var peer = CompactJose.ImportSignatureKey(signingSpki);
            PullExchangeProtocol.VerifyIntegrityNotice(notice, transferId, PullExchangeProtocol.RequestIntegrityFailed, peer, senderKeyId);
            return new PeerIntegrityException(notifyPeer: false);
        }
        catch (Exception error) when (IsExchangeFailure(error))
        {
            // Не отправляем встречное уведомление ни на подтверждённый отказ,
            // ни на попытку выдать некорректный кадр за такое уведомление.
            return new PeerIntegrityException(error, notifyPeer: false);
        }
    }

    private void TryNotifyPeer(string transferId, byte[] secret, Func<ECDsa> openSigner, bool ownSigner)
    {
        try
        {
            var signer = openSigner();
            try
            {
                byte[] notice = Encoding.ASCII.GetBytes(PullExchangeProtocol.SignIntegrityNotice(transferId,
                    PullExchangeProtocol.ResponseIntegrityFailed, signer, peerSigningKeyId));
                byte[] plain = PullExchangeProtocol.Pack(new PullCommand(PullExchangeProtocol.AbortIntegrity), notice);
                try
                {
                    // Подписываем и шифруем до освобождения ключа сеанса.
                    // Фоновая отправка получит только готовый шифрокадр.
                    _ = PostIntegrityNoticeAsync(PullExchangeProtocol.SealFrame(transferId, secret, plain));
                }
                finally { CryptographicOperations.ZeroMemory(plain); }
            }
            finally { if (ownSigner) signer.Dispose(); }
        }
        catch (Exception error) when (IsExchangeFailure(error) || error is InvalidOperationException or UnauthorizedAccessException)
        {
            // Ошибка оповещения не заменяет уже обнаруженный локальный сбой.
        }
    }

    private async Task PostIntegrityNoticeAsync(byte[] frame)
    {
        try
        {
            using var deadline = StartWait(CancellationToken.None, Min(timeout, MaximumAttemptTime));
            await PostAsync(PullExchangeProtocol.FrameMediaType, frame, PullExchangeProtocol.MaximumIntegrityNoticeBytes, deadline.Token);
        }
        catch (Exception error) when (IsExchangeFailure(error) || error is OperationCanceledException or InvalidOperationException)
        {
            // Только одна попытка на прежний адрес. Нет повтора передачи,
            // смены транспорта или ожидания подтверждения в исходном запросе.
        }
    }

    private async Task<byte[]> PostAsync(string mediaType, byte[] body, int maximum, CancellationToken token)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, endpoint)
        {
            Version = HttpVersion.Version11, VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent(body)
        };
        message.Headers.ExpectContinue = false;
        message.Content.Headers.ContentType = new MediaTypeHeaderValue(mediaType);
        using var response = await http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, token);
        response.EnsureSuccessStatusCode();
        if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentType?.MediaType != mediaType ||
            response.Content.Headers.ContentEncoding.Count != 0 || response.Content.Headers.ContentLength > maximum)
            throw new InvalidDataException("Некорректный HTTP-ответ передачи BlockPost.");
        await using var input = await response.Content.ReadAsStreamAsync(token);
        int? expected = (int?)response.Content.Headers.ContentLength;
        var buffer = new byte[expected ?? (maximum + 1)];
        int received = 0;
        while (received < buffer.Length)
        {
            int read = await input.ReadAsync(buffer.AsMemory(received), token);
            if (read == 0)
                break;
            received += read;
        }
        if (expected is { } length && received != length)
            throw new EndOfStreamException("HTTP-ответ передачи прервался.");
        if (received > maximum)
            throw new InvalidDataException("HTTP-ответ превышает лимит передачи BlockPost.");
        return received == buffer.Length ? buffer : buffer.AsSpan(0, received).ToArray();
    }

    private static async Task<T> RetryAsync<T>(Func<CancellationToken, Action, Task<T>> operation, CancellationToken token,
        ResumeBudget retryBudget, bool retry = true, FrameTransport? transport = null)
    {
        while (true)
        {
            var window = retryBudget.BeginAttempt(token);
            using var attempt = StartWait(token, window);
            try
            {
                return await operation(attempt.Token, () => ObserveAttemptProgress(attempt, retryBudget));
            }
            catch (Exception error) when (retry && !token.IsCancellationRequested && retryBudget.HasAttemptLeft &&
                IsTransientTransportFailure(error))
            {
                var delay = retryBudget.DelayBeforeRetry(token);
                transport?.SwitchAfterFailure();
                await Task.Delay(delay, token);
            }
        }
    }

    private static void ObserveAttemptProgress(CancellationTokenSource attempt, ResumeBudget budget)
    {
        if (attempt.IsCancellationRequested)
            return;
        // Новые фрагменты продлевают ожидание, а запас повторов возвращает только целая часть.
        budget.ObserveActivity();
        attempt.CancelAfter(budget.AttemptIdleTime);
    }

    private static bool IsTransientTransportFailure(Exception error)
    {
        if (error is InvalidDataException or CryptographicException)
            return false;
        if (error is HttpRequestException requestError)
            return requestError.HttpRequestError != HttpRequestError.SecureConnectionError &&
                requestError.StatusCode is null or HttpStatusCode.RequestTimeout or HttpStatusCode.BadGateway or
                    HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout;
        return error is IOException or SocketException or OperationCanceledException;
    }

    private static TimeSpan Min(TimeSpan left, TimeSpan right) => left <= right ? left : right;

    private static CancellationTokenSource StartWait(CancellationToken token, TimeSpan duration)
    {
        var wait = CancellationTokenSource.CreateLinkedTokenSource(token);
        wait.CancelAfter(duration);
        return wait;
    }

    private sealed class ResumeBudget(TimeSpan configuredTimeout)
    {
        private const int MaximumRetries = 4;
        private const int RetryStepSeconds = 2;
        private static readonly TimeSpan ProgressTimeout =
            MaximumAttemptTime * (MaximumRetries + 1) +
            TimeSpan.FromSeconds(RetryStepSeconds * MaximumRetries * (MaximumRetries + 1) / 2);
        private readonly TimeSpan attemptTimeout = Min(configuredTimeout, MaximumAttemptTime);
        private int attemptsUsed;
        private long confirmedRequestParts;
        private long confirmedReplyParts;
        private long lastProgress = Stopwatch.GetTimestamp();

        public bool HasAttemptLeft => attemptsUsed <= MaximumRetries;
        public TimeSpan AttemptIdleTime => attemptTimeout;
        public void ObserveActivity() => Volatile.Write(ref lastProgress, Stopwatch.GetTimestamp());

        public TimeSpan BeginAttempt(CancellationToken token)
        {
            var remaining = Remaining(token);
            if (!HasAttemptLeft)
                throw new OperationCanceledException("Исчерпаны попытки ожидания новой части BlockPost.");
            attemptsUsed++;
            return Min(remaining, attemptTimeout);
        }

        public TimeSpan DelayBeforeRetry(CancellationToken token)
        {
            var delay = TimeSpan.FromSeconds(RetryStepSeconds * attemptsUsed);
            if (Remaining(token) <= delay)
                throw new OperationCanceledException("Истекло время ожидания новой части BlockPost.");
            return delay;
        }

        public TimeSpan Remaining(CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            // В окно входят первая попытка, четыре повтора и паузы между ними.
            var remaining = ProgressTimeout - Stopwatch.GetElapsedTime(Volatile.Read(ref lastProgress));
            if (remaining <= TimeSpan.Zero)
                throw new OperationCanceledException("Истекло время ожидания новой части BlockPost.");
            return remaining;
        }

        public void ConfirmRequest(long committedParts, CancellationToken token) => Confirm(ref confirmedRequestParts, committedParts, token);
        public void ConfirmReply(long committedParts, CancellationToken token) => Confirm(ref confirmedReplyParts, committedParts, token);

        private void Confirm(ref long checkpoint, long committedParts, CancellationToken token)
        {
            // Нумерация частей начинается заново в ответе. Повтор уже подтверждённой части
            // любого направления не должен возвращать израсходованные попытки.
            Remaining(token);
            if (committedParts <= checkpoint)
                return;
            checkpoint = committedParts;
            attemptsUsed = 0;
            ObserveActivity();
        }
    }

    private sealed class UploadWindowRejectedException(int statusCode) : Exception
    {
        public int StatusCode { get; } = statusCode;
    }

    private sealed class HttpUploadModeSelection
    {
        private int confirmedParts;
        private long bytes;
        private long elapsedTicks;
        private UploadMeasurement? reference;

        public bool UseMixed { get; private set; } = true;

        public void ObserveWindow(bool mixed, int byteCount, TimeSpan elapsed)
        {
            if (mixed != UseMixed || elapsed <= TimeSpan.Zero)
                return;

            confirmedParts += PullExchangeProtocol.UploadWindowSize;
            bytes += byteCount;
            elapsedTicks += elapsed.Ticks;
            if (confirmedParts < ConfirmedPartsPerTransportSample)
                return;

            var sample = new UploadMeasurement(bytes, elapsedTicks);
            confirmedParts = 0;
            bytes = 0;
            elapsedTicks = 0;

            if (reference is not { } previous)
            {
                // После замера выбранного режима проверяем второй на таком же
                // числе частей. Старые измерения к новому сравнению не примешиваем.
                reference = sample;
                UseMixed = !mixed;
            }
            else
            {
                // При равной скорости оставляем две полосы TCP.
                UseMixed = mixed ? sample.IsFasterThan(previous) : previous.IsFasterThan(sample);
                reference = null;
            }
        }
    }

    private readonly record struct UploadMeasurement(long Bytes, long ElapsedTicks)
    {
        public bool IsFasterThan(UploadMeasurement other) =>
            (decimal)Bytes * other.ElapsedTicks > (decimal)other.Bytes * ElapsedTicks;
    }

    private sealed class FrameTransport(PullHttpExchange owner, string id, byte[] secret, string senderKeyId, int? udpPort) : IAsyncDisposable
    {
        private const int UdpPartsBeforeFirstHttpSample = 2;
        private readonly HttpUploadModeSelection httpUploadMode = new();
        private IPullDatagramExchange? udp;
        private bool preferUdp = udpPort.HasValue;
        private bool confirmedUdpUpload;
        private bool hybridUdpStopped;
        private bool udpProbeSilent;
        private bool httpSlicesRejected;
        private bool sampledHttp;
        private long sampleBytes;
        private long sampleTicks;
        private int sampleParts;

        public string Id { get; } = id;
        public byte[] Secret { get; } = secret;
        public bool UsesUdp => preferUdp;
        private bool CanUseHybridUdp => udpPort.HasValue && confirmedUdpUpload && !hybridUdpStopped && !udpProbeSilent;
        public bool PrefersHybridUdp => CanUseHybridUdp && httpUploadMode.UseMixed;
        public int TransportFailures { get; private set; }
        public bool? WindowAvailable { get; set; }
        public bool? HttpWindowAvailable { get; set; }
        public bool SupportsDatagramWindow => udpPort is int port && GetDatagram(port).SupportsUploadWindow;
        public bool SupportsPartStatus { get; set; } = true;
        public bool UseHttpSlices { get; private set; }
        public int HttpSliceBytes { get; private set; } = PullExchangeProtocol.MaximumHttpSliceBytes / 2;
        public PeerIntegrityException ReportedIntegrityFailure(string notice, bool validShape) =>
            owner.ReportedIntegrityFailure(notice, Id, senderKeyId, validShape);

        // Если проба приходится на вторую часть, не отправляем её заранее в окне KCP.
        public bool CanUseUploadWindow(long first, long totalParts) => preferUdp &&
            !TransportSampleDue(first, totalParts) && !TransportSampleDue(first + 1, totalParts, additionalParts: 1);

        private bool TransportSampleDue(long part, long totalParts, int additionalParts = 0) =>
            part >= UdpPartsBeforeFirstHttpSample && totalParts >= 6 &&
            (preferUdp || CanUseHybridUdp) &&
            sampleParts + additionalParts >= (preferUdp && !sampledHttp ? UdpPartsBeforeFirstHttpSample : ConfirmedPartsPerTransportSample);

        public bool StartTransportSample(long part, long totalParts)
        {
            if (!TransportSampleDue(part, totalParts))
                return false;
            // Проба отправляет следующую часть ровно один раз по другому пути.
            sampledHttp |= preferUdp;
            preferUdp = !preferUdp;
            return true;
        }

        public void ObserveUpload(int bytes, TimeSpan elapsed, bool usedUdp, int failures, bool transportSample)
        {
            // Сравниваем время до проверенного подтверждения. Часть, завершённая через
            // запасной транспорт, не подходит для сравнения.
            bool comparable = failures == TransportFailures && usedUdp == UsesUdp && elapsed > TimeSpan.Zero;
            if (comparable && usedUdp)
            {
                confirmedUdpUpload = true;
                udpProbeSilent = false;
            }
            if (transportSample)
            {
                if (comparable)
                {
                    var sample = new UploadMeasurement(bytes, elapsed.Ticks);
                    var reference = new UploadMeasurement(sampleBytes, sampleTicks);
                    // При равной скорости сохраняем транспорт, выбранный до пробы.
                    preferUdp = sample.IsFasterThan(reference) ? usedUdp : !usedUdp;
                }
                ResetTransportSample();
            }
            else if (comparable && (usedUdp || CanUseHybridUdp))
            {
                sampleBytes += bytes;
                sampleTicks += elapsed.Ticks;
                sampleParts++;
            }
        }

        public void ObserveHttpUploadWindow(bool mixed, int bytes, TimeSpan elapsed)
        {
            ResetTransportSample();
            if (CanUseHybridUdp)
                httpUploadMode.ObserveWindow(mixed, bytes, elapsed);
        }

        private void ResetTransportSample()
        {
            sampleBytes = 0;
            sampleTicks = 0;
            sampleParts = 0;
        }

        private IPullDatagramExchange GetDatagram(int port) =>
            udp ??= owner.openDatagram!(owner.endpoint.IdnHost, port, Id, Secret);

        public Task ExchangeUploadWindowAsync(IReadOnlyList<byte[]> frames, Action<int, byte[]> onReply,
            Action observeProgress, CancellationToken token) =>
            GetDatagram(udpPort!.Value).ExchangeUploadWindowAsync(frames, onReply, observeProgress, token);

        public Task<byte[]> ExchangeAsync(byte[] frame, bool forceHttp, CancellationToken token, Action? observeProgress,
            bool forceUdp = false)
        {
            if (!forceHttp && (preferUdp || forceUdp) && udpPort is int port)
            {
                var datagram = GetDatagram(port);
                return observeProgress is null
                    ? datagram.ExchangeAsync(frame, token)
                    : datagram.ExchangeAsync(frame, token, observeProgress);
            }
            return owner.PostAsync(PullExchangeProtocol.FrameMediaType, frame, PullExchangeProtocol.FrameBytes, token);
        }

        // Если ответ всё ещё поступает, используем следующую попытку KCP для
        // докачки. При отсутствии новых фрагментов пробуем второй транспорт.
        public void SwitchAfterFailure()
        {
            TransportFailures++;
            // При тишине KCP не запускаем плановую пробу из рабочего TCP.
            // Аварийная смена пути сохраняется и может снова подтвердить KCP.
            if (preferUdp && udp?.ReceivedReplyProgress != true)
                udpProbeSilent = true;
            preferUdp = !hybridUdpStopped && udpPort.HasValue && (!preferUdp || udp?.ReceivedReplyProgress == true);
            ResetTransportSample();
        }

        public void StopHybridUdp()
        {
            if (hybridUdpStopped)
                return;
            hybridUdpStopped = true;
            preferUdp = false;
            TransportFailures++;
            ResetTransportSample();
        }

        public void FallBackFromUploadWindow()
        {
            TransportFailures++;
            WindowAvailable = false;
            preferUdp = false;
            udpProbeSilent = true;
            ResetTransportSample();
        }

        public void RecordSlowHttpPart(bool alreadySegmented)
        {
            if (httpSlicesRejected)
                return;
            UseHttpSlices = true;
            if (alreadySegmented)
                HttpSliceBytes = Math.Max(PullExchangeProtocol.MaximumHttpSliceBytes / 32, HttpSliceBytes / 2);
        }

        public void RememberHttpSliceSize(int size) => HttpSliceBytes = size;

        public void RejectHttpSlices()
        {
            httpSlicesRejected = true;
            UseHttpSlices = false;
        }

        public ValueTask DisposeAsync() => udp?.DisposeAsync() ?? ValueTask.CompletedTask;
    }

    private sealed class HttpPartSlices : IDisposable
    {
        private readonly long part;
        private readonly int length;
        private readonly byte[]? upload;
        private byte[]? download;
        private int offset;
        private string? digest;

        public HttpPartSlices(long part, byte[] upload) : this(part, upload.Length) => this.upload = upload;
        public HttpPartSlices(long part, int length) => (this.part, this.length) = (part, length);
        public string Digest => digest ??= Convert.ToHexStringLower(SHA256.HashData(upload!));
        public int WindowSliceBytes { get; private set; }

        public async Task<(PullProgress Progress, byte[] Bytes)?> ExchangeAsync(
            FrameTransport transport, Action observeProgress, CancellationToken token,
            TimeSpan? windowAttemptTime = null, Task<Exception?>? predecessor = null)
        {
            if (windowAttemptTime.HasValue)
                WindowSliceBytes = transport.HttpSliceBytes;
            while (offset < length)
            {
                int count = Math.Min(windowAttemptTime.HasValue ? WindowSliceBytes : transport.HttpSliceBytes, length - offset);
                if (offset + count == length && predecessor is not null &&
                    await predecessor.WaitAsync(token) is not null)
                    throw new OperationCanceledException(token);
                var command = upload is null
                    ? new PullCommand(PullExchangeProtocol.FetchSlice, part) { Offset = offset, SliceLength = count }
                    : new PullCommand(PullExchangeProtocol.StoreSlice, part) { Offset = offset, PartSha256 = Digest };
                byte[] frame = SealCommand(transport, command, upload is null ? [] : upload.AsSpan(offset, count));
                long started = Stopwatch.GetTimestamp();
                var (progress, bytes) = await ExchangeFrameAsync(transport, frame, forceHttp: true, token);
                try
                {
                    if (progress.Processing || progress.Reply is not null || progress.UploadWindow is not null ||
                        windowAttemptTime.HasValue &&
                        (bytes.Length != 0 || progress.Error != 0 && progress.NextOffset is not null))
                        throw new InvalidDataException("Некорректный ответ на фрагмент BlockPost.");
                    if (progress.Error != 0)
                    {
                        // Старый шлюз возвращает защищённый 400 без смещения.
                        // После принятого фрагмента такой ответ уже не означает старую версию.
                        if (!windowAttemptTime.HasValue && offset == 0 && bytes.Length == 0 && progress.NextOffset is null &&
                            progress.Error == StatusCodes.Status400BadRequest)
                        {
                            transport.RejectHttpSlices();
                            return null;
                        }
                        return (progress, []);
                    }
                    if (progress.NextOffset is not int next || next < offset + count || next > length)
                        throw new InvalidDataException("Шлюз подтвердил неверное смещение фрагмента BlockPost.");

                    if (upload is null)
                    {
                        if (progress.NextPart != part || next != offset + count || bytes.Length != count)
                            throw new PeerIntegrityException();
                        download ??= new byte[length];
                        bytes.CopyTo(download, offset);
                    }
                    else if (bytes.Length != 0 ||
                        progress.NextPart != (next == length ? part + 1 : part) &&
                        !(predecessor is not null && next < length && progress.NextPart == part - 1))
                    {
                        throw new InvalidDataException("Шлюз подтвердил неверный номер части BlockPost.");
                    }
                    // Увеличиваем порцию только после свежего точного ACK, полученного
                    // с запасом не менее половины текущего срока бездействия.
                    if (windowAttemptTime is { } idle && next == offset + count && next < length &&
                        Stopwatch.GetElapsedTime(started) <= idle / 2)
                        WindowSliceBytes = Math.Min(PullExchangeProtocol.MaximumHttpSliceBytes, WindowSliceBytes * 2);
                    offset = next;
                    observeProgress();
                }
                finally { CryptographicOperations.ZeroMemory(bytes); }
            }
            byte[] result = download ?? [];
            download = null;
            return (new PullProgress(upload is null ? part : part + 1), result);
        }

        public void Dispose()
        {
            if (download is not null)
                CryptographicOperations.ZeroMemory(download);
        }
    }

    private static bool IsExchangeFailure(Exception error) => error is HttpRequestException or IOException or SocketException or
        CryptographicException or FormatException or JsonException or InvalidDataException;

    private sealed class PeerIntegrityException(Exception? inner = null, bool notifyPeer = true)
        : CryptographicException("Ответ шлюза BlockPost не прошёл проверку подлинности.", inner)
    {
        public bool NotifyPeer { get; } = notifyPeer;
    }

    private static PullExchangeResult LocalError(int status, string text) =>
        new(status, [new("Content-Type", "text/plain; charset=utf-8"), new("Cache-Control", "no-store")], false,
            Encoding.UTF8.GetBytes(text));

    private static PullExchangeResult RemoteFailure(int status) => status is >= 400 and <= 599
        ? LocalError(status, status == 502 ? "Результат запроса неизвестен." : "Шлюз BlockPost отклонил передачу.")
        : throw new InvalidDataException("Некорректный код отказа BlockPost.");

    public void Dispose() => http.Dispose();

    private sealed class PrefixedStream(byte[] prefix, Stream source) : Stream
    {
        private int offset;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken token = default)
        {
            token.ThrowIfCancellationRequested();
            if (offset == prefix.Length)
                return source.ReadAsync(destination, token);
            int count = Math.Min(destination.Length, prefix.Length - offset);
            prefix.AsMemory(offset, count).CopyTo(destination);
            offset += count;
            return ValueTask.FromResult(count);
        }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void Flush() => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
