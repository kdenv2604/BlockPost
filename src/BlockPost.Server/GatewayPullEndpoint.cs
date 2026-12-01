using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BlockPost;
using BlockPost.Audit;
using BlockPost.Exchange;
using BlockPost.Installation;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.HttpResults;

internal sealed class GatewayPullEndpoint(
    ServerSetup setup,
    GatewayTrustRegistry trust,
    BlacklistStore blacklist,
    ExchangeReplayStore replay,
    AstraUpstream upstream,
    PullSpool spool,
    TransferLimits limits,
    TimeSpan idleLifetime,
    Guid installationId,
    GatewayExchangeSettings settings,
    LearningStore learning) : IDisposable
{
    private static readonly TimeSpan InlineDispatchWait = TimeSpan.FromMilliseconds(1500);
    private readonly PullTransferTable<Session> sessions = new(limits, idleLifetime);
    private readonly HttpRouteTable routes = new(settings.HttpRoutes);
    private readonly TimeSpan timeout = TimeSpan.FromSeconds(settings.UpstreamTimeoutSeconds);
    private readonly int maximumOfferBytes = Math.Min(settings.MaximumEnvelopeBytes, PullExchangeProtocol.RequiredEnvelopeBytes);
    private readonly ExchangeProtocol control = PullExchangeProtocol.CreateControlProtocol(
        Math.Min(settings.MaximumEnvelopeBytes, PullExchangeProtocol.RequiredEnvelopeBytes));

    public async Task<IResult> ExchangeAsync(HttpContext context, IReadOnlySet<string>? wanKeyIds = null, int? udpPort = null)
    {
        bool offer = string.Equals(context.Request.ContentType, PullExchangeProtocol.OfferMediaType,
            StringComparison.OrdinalIgnoreCase);
        if (!offer && !string.Equals(context.Request.ContentType, PullExchangeProtocol.FrameMediaType,
                StringComparison.OrdinalIgnoreCase) || context.Request.Headers.ContainsKey("Content-Encoding"))
            return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);

        int limit = offer ? maximumOfferBytes : PullExchangeProtocol.FrameBytes;
        if (context.Request.ContentLength > limit)
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } feature)
            feature.MaxRequestBodySize = limit;

        try
        {
            // Для части достаточно проверить карточку и маркер тома. Ключи узла и
            // прикладное состояние проверяются при подписанном манифесте.
            Guid activeInstallation = offer
                ? setup.Gate.OpenExisting(setup.ValidateReadyState)
                : setup.Gate.OpenExisting(static _ => { });
            if (activeInstallation != installationId)
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);

            using var inputDeadline = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            inputDeadline.CancelAfter(timeout);
            byte[] body = await ReadBodyAsync(context.Request.Body, limit, inputDeadline, timeout);
            return offer
                ? await AcceptOfferAsync(context, body, wanKeyIds, udpPort)
                : await HandleFrameAsync(context, body, wanKeyIds);
        }
        catch (BadHttpRequestException error) { return Results.StatusCode(error.StatusCode); }
        catch (PullLimitException) { return Results.StatusCode(StatusCodes.Status413PayloadTooLarge); }
        catch (OperationCanceledException) when (!context.RequestAborted.IsCancellationRequested)
        {
            return Results.StatusCode(StatusCodes.Status408RequestTimeout);
        }
        catch (Exception error) when (IsUnavailable(error))
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
        catch (Exception error) when (IsInvalidMessage(error))
        {
            return Results.StatusCode(StatusCodes.Status400BadRequest);
        }
    }

    public void Dispose() => sessions.Dispose();

    public byte[]? TryCopyUdpSecret(string id, IReadOnlySet<string> wanKeyIds)
    {
        using var lease = OpenUdpSession(id, wanKeyIds);
        // Lease удерживает секрет, даже если параллельный HTTP Complete уже убирает сессию из реестра.
        return lease?.Value.Secret.ToArray();
    }

    public bool IsUdpAdmitted(string id, IReadOnlySet<string> wanKeyIds)
    {
        using var lease = OpenUdpSession(id, wanKeyIds);
        return lease is not null;
    }

    public bool ObserveUdpProgress(string id, IReadOnlySet<string> wanKeyIds)
    {
        using var lease = OpenUdpSession(id, wanKeyIds);
        return lease?.Touch() == true;
    }

    public async Task<byte[]?> DispatchUdpAsync(byte[] frame, IPEndPoint remote, CancellationToken token,
        IReadOnlySet<string> wanKeyIds)
    {
        if (frame.Length > PullExchangeProtocol.FrameBytes)
            return null;
        try
        {
            if (setup.Gate.OpenExisting(static _ => { }) != installationId)
                return null;

            // Тот же обработчик частей и журнал. Прямой адрес берём из принятой датаграммы,
            // поэтому HTTP-заголовки здесь отсутствуют и не участвуют в определении источника.
            var context = new DefaultHttpContext { RequestAborted = token };
            context.Connection.RemoteIpAddress = remote.Address;
            context.Connection.RemotePort = remote.Port;
            var result = await HandleFrameAsync(context, frame, wanKeyIds, fromUdp: true);
            return result is FileContentHttpResult reply ? reply.FileContents.ToArray() : null;
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { return null; }
        catch (Exception error) when (IsInvalidMessage(error) || IsUnavailable(error) || error is PullLimitException)
        {
            return null;
        }
    }

    private PullTransferTable<Session>.Lease? OpenUdpSession(string id, IReadOnlySet<string> wanKeyIds)
    {
        PullTransferTable<Session>.Lease? lease = null;
        bool admitted = false;
        try
        {
            lease = sessions.TryOpen(id);
            if (lease?.Value is not { FromWan: true, Role: ExchangeProtocol.GatewayRole } session ||
                blacklist.Contains(session.Peer.Fingerprint) || FindAllowedPeer(session, wanKeyIds) is null ||
                setup.Gate.OpenExisting(static _ => { }) != installationId)
                return null;

            // Проверки доверия читают внешнее состояние. Пока они шли, передача могла
            // истечь или завершиться по HTTPS. Проверяем ту же запись без продления срока.
            using var current = sessions.TryOpen(id);
            admitted = current is not null && ReferenceEquals(current.Value, session);
            return admitted ? lease : null;
        }
        catch (Exception error) when (IsInvalidMessage(error) || IsUnavailable(error)) { return null; }
        finally
        {
            if (!admitted)
                lease?.Dispose();
        }
    }

    private async Task<IResult> AcceptOfferAsync(HttpContext context, byte[] body, IReadOnlySet<string>? wanKeyIds,
        int? udpPort)
    {
        if (!Ascii.IsValid(body))
            return Results.StatusCode(StatusCodes.Status400BadRequest);
        string jws = Encoding.ASCII.GetString(body);
        string keyId = control.ReadSigner(jws);
        var entry = trust.Find(keyId, wanKeyIds);
        if (entry is null)
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        using var keys = setup.Keys().Load();
        byte[] senderKey = Convert.FromBase64String(entry.SigningSpki);
        using var signer = CompactJose.ImportSignatureKey(senderKey);
        string recipientId = CompactJose.GetKeyId(keys.ExportEncryptionSpki());
        string localSigningKeyId = CompactJose.GetKeyId(keys.ExportSigningSpki());
        var envelope = control.VerifyRequest(jws, signer, keyId, recipientId, DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            settings.MaximumLifetimeSeconds, settings.AllowedClockSkewSeconds);
        var peer = new VerifiedConnectionPeer("SHA256:" + Convert.ToHexString(SHA256.HashData(senderKey)),
            entry.Role == ExchangeProtocol.ClientRole ? ConnectionPeerRole.Client : ConnectionPeerRole.Gateway, entry.Name);
        if (blacklist.Contains(peer.Fingerprint))
            return Block(context, peer);
        if (!string.Equals(entry.Role, envelope.Role, StringComparison.Ordinal))
            return Results.StatusCode(StatusCodes.Status403Forbidden);

        var content = control.OpenRequest(envelope, keys.DecryptionKey);
        byte[] inline = [];
        byte[] inlineReply = [];
        try
        {
            var manifest = PullExchangeProtocol.Unpack<PullManifest>(content.Body, out inline);
            int inlineLength = manifest.Length <= PullSpool.PartBytes ? (int)manifest.Length : 0;
            bool needsGrant = !entry.Origins.Contains(content.Origin, StringComparer.Ordinal);
            if (needsGrant && !entry.IsLearned)
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            if (!routes.TryResolve(content.Origin, content.Target, out var destination) ||
                HttpMethods.IsConnect(content.Method) || HttpMethods.IsTrace(content.Method) ||
                content.Headers.Any(header => header.Name.Equals("Upgrade", StringComparison.OrdinalIgnoreCase)))
                return Results.StatusCode(StatusCodes.Status400BadRequest);
            // Объект политики маршрута целиком заменяет общий: null внутри него снимает
            // соответствующий предел. Отсутствие обоих объектов не вводит скрытого потолка.
            var bodyLimits = destination.PullBodyLimits ?? settings.Pull?.DefaultBodyLimits;
            if (bodyLimits?.MaximumRequestBodyBytes is { } maximumRequest && manifest.Length > maximumRequest)
                return Reply(new PullStart([], 0, Error: StatusCodes.Status413PayloadTooLarge));
            if (envelope.ExpiresAtUnixSeconds <= DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                return Results.StatusCode(StatusCodes.Status400BadRequest);
            bool invalidInline = inline.Length != inlineLength || manifest.Length <= PullSpool.PartBytes &&
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(inline), Convert.FromHexString(manifest.Sha256));
            // Повреждённое предложение не выдаёт право на маршрут в режиме обучения.
            // Подписанное уведомление доступно отправителю, чей доступ уже подтверждён.
            if (invalidInline && needsGrant)
                return Results.StatusCode(StatusCodes.Status400BadRequest);
            if (!replay.TryReserve(keyId, envelope.RequestId, envelope.ExpiresAtUnixSeconds))
                return Results.StatusCode(StatusCodes.Status409Conflict);
            if (invalidInline)
            {
                var notice = PullExchangeProtocol.SignIntegrityNotice(manifest.Id, PullExchangeProtocol.RequestIntegrityFailed,
                    keys.SigningKey, keyId);
                return Reply(new PullStart([], 0, Error: StatusCodes.Status400BadRequest) { IntegrityNotice = notice });
            }
            if (needsGrant && !learning.TryGrantHttp(peer.Fingerprint, content.Origin))
                return blacklist.Contains(peer.Fingerprint) ? Block(context, peer) :
                    Results.StatusCode(StatusCodes.Status403Forbidden);

            var request = new PullRequest(content.Origin, content.Target, content.Method, content.Headers);
            using var lease = sessions.TryOpen(manifest.Id, () => new Session(keyId, envelope.Role, peer, request, manifest,
                bodyLimits?.MaximumResponseBodyBytes, wanKeyIds is not null, localSigningKeyId));
            if (lease is null)
                // Подписанный отказ до начала передачи. Отправитель возвращает 503
                // вызывающему и не повторяет предложение как при сетевом сбое.
                return Reply(new PullStart([], 0, Error: StatusCodes.Status503ServiceUnavailable));

            var session = lease.Value;
            await session.Gate.WaitAsync(context.RequestAborted);
            try
            {
                if (session.FromWan != (wanKeyIds is not null) || session.LocalSigningKeyId != localSigningKeyId ||
                    !session.Matches(keyId, envelope.Role, request, manifest))
                    return Results.StatusCode(StatusCodes.Status409Conflict);
                if (blacklist.Contains(session.Peer.Fingerprint))
                    return Block(context, session.Peer);
                if (FindAllowedPeer(session, wanKeyIds) is null)
                    return Results.StatusCode(StatusCodes.Status403Forbidden);
                if (!lease.Touch())
                    return Results.StatusCode(StatusCodes.Status410Gone);
                session.Receiver ??= spool.BeginReceive(manifest);
                if (inline.Length != 0 && session.NextPart == 0)
                    await StorePartAsync(session, 0, inline, context.RequestAborted);

                if (manifest.Length <= PullSpool.PartBytes)
                {
                    context.RequestAborted.ThrowIfCancellationRequested();
                    // Маленький запрос уже получен целиком. Если приложение отвечает быстро,
                    // возвращаем результат в том же конверте. Иначе его заберут через Status.
                    await WaitForInlineDispatchAsync(context, session);
                }
                bool processing = session.Dispatch is { IsCompleted: false };
                if (!processing && session.IntegrityNotice is { } notice)
                    return Reply(new PullStart([], 0, Error: session.Error) { IntegrityNotice = notice });
                if (!processing)
                    inlineReply = await ReadInlineReplyAsync(session, context.RequestAborted);
                int error = processing ? 0 : session.Error;
                return Reply(new PullStart(session.Secret, session.NextPart, processing ? null : session.ReplyMetadata, error)
                {
                    UdpPort = session is { FromWan: true, Role: ExchangeProtocol.GatewayRole } && error == 0 ? udpPort : null
                }, inlineReply);
            }
            finally
            {
                session.Gate.Release();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inline);
            CryptographicOperations.ZeroMemory(inlineReply);
            CryptographicOperations.ZeroMemory(content.Body);
            CryptographicOperations.ZeroMemory(content.ReplyKey);
        }

        IResult Reply(PullStart start, byte[]? inlineBody = null)
        {
            byte[] plaintext = PullExchangeProtocol.Pack(start, inlineBody);
            try
            {
                // Даже отказ до создания сессии подтверждён подписью шлюза и связан
                // с исходным предложением; посредник не может подменить его обычным HTTP 413.
                string reply = control.SealReply(new ReplyContent(StatusCodes.Status200OK, [], plaintext),
                    envelope.RequestId, jws, content.ReplyKey, keys.SigningKey, localSigningKeyId);
                return Results.Bytes(Encoding.ASCII.GetBytes(reply), PullExchangeProtocol.OfferMediaType);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    private async Task<IResult> HandleFrameAsync(HttpContext context, byte[] frame, IReadOnlySet<string>? wanKeyIds,
        bool fromUdp = false)
    {
        string id = PullExchangeProtocol.ReadTransferId(frame);
        using var lease = sessions.TryOpen(id);
        if (lease is null)
            return Results.StatusCode(StatusCodes.Status410Gone);

        var session = lease.Value;
        // Доверие задаётся входом, а не IP. Кадр из другой сети может продолжить передачу
        // на том же входе, но внешний и локальный входы не разделяют допуск к сессии.
        if (session.FromWan != (wanKeyIds is not null) || fromUdp && session.Role != ExchangeProtocol.GatewayRole)
            return Results.StatusCode(StatusCodes.Status410Gone);
        // По одному открытому идентификатору нельзя занять очередь операций объекта.
        byte[] plaintext = PullExchangeProtocol.OpenFrame(id, session.Secret, frame);
        bool locked = false;
        try
        {
            await session.Gate.WaitAsync(context.RequestAborted);
            locked = true;
            byte[] data = [];
            byte[] response = [];
            try
            {
                if (blacklist.Contains(session.Peer.Fingerprint))
                    return Block(context, session.Peer);
                var allowedPeer = FindAllowedPeer(session, wanKeyIds);
                if (allowedPeer is null)
                    return fromUdp ? Results.Empty : Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status403Forbidden));
                PullCommand? command;
                try
                {
                    command = PullExchangeProtocol.Unpack<PullCommand>(plaintext, out data);
                }
                catch (Exception error) when (IsInvalidMessage(error))
                {
                    command = null;
                }

                bool sliceCommand = command?.Operation is PullExchangeProtocol.StoreSlice or PullExchangeProtocol.FetchSlice;
                bool windowCommand = command?.Operation is PullExchangeProtocol.UploadWindow or PullExchangeProtocol.UploadHttpWindow;
                if (fromUdp && (sliceCommand || windowCommand ||
                    command?.Operation is PullExchangeProtocol.AbortIntegrity or PullExchangeProtocol.Status))
                    return Results.Empty;

                bool isCurrent;
                if (sliceCommand || windowCommand ||
                    command?.Operation is PullExchangeProtocol.PartStatus or PullExchangeProtocol.AbortIntegrity)
                {
                    // Запросы о состоянии и возможностях не продлевают срок.
                    // Для порций продление происходит после нового прогресса.
                    using var current = sessions.TryOpen(id);
                    isCurrent = current is not null && ReferenceEquals(current.Value, session);
                }
                else
                {
                    isCurrent = lease.Touch();
                }
                if (!isCurrent)
                    return fromUdp ? Results.Empty : Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status410Gone));

                if (command is null || session.Receiver is null ||
                    (command.Operation is not (PullExchangeProtocol.StorePart or PullExchangeProtocol.StoreSlice or PullExchangeProtocol.AbortIntegrity) &&
                        data.Length != 0) ||
                    (command.Operation is not (PullExchangeProtocol.PartStatus or PullExchangeProtocol.StoreSlice) &&
                        command.PartSha256 is not null) ||
                    (!sliceCommand && command.Offset is not null) ||
                    (command.Operation != PullExchangeProtocol.FetchSlice && command.SliceLength is not null))
                    return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status400BadRequest));

                switch (command.Operation)
                {
                    case PullExchangeProtocol.StorePart:
                        int error = await StorePartAsync(session, command.Part, data, context.RequestAborted);
                        return Reply(new PullProgress(session.NextPart, Error: error));

                    case PullExchangeProtocol.StoreSlice:
                        var (stored, advanced) = await StoreSliceAsync(session, command, data, context.RequestAborted);
                        if (advanced && !lease.Touch())
                            return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status410Gone));
                        return Reply(stored);

                    case PullExchangeProtocol.PartStatus:
                        return Reply(new PullProgress(session.NextPart, Error: GetStorePartStatus(session, command)));

                    case PullExchangeProtocol.UploadWindow when command.Part == -1:
                        return Reply(new PullProgress(session.NextPart) { UploadWindow = PullExchangeProtocol.UploadWindowSize });

                    case PullExchangeProtocol.UploadHttpWindow when command.Part == -1 && session.Role == ExchangeProtocol.GatewayRole:
                        session.HttpUploadWindow = true;
                        return Reply(new PullProgress(session.NextPart) { UploadWindow = PullExchangeProtocol.UploadWindowSize });

                    case PullExchangeProtocol.Status when command.Part == -1:
                        if (session.NextPart != session.Manifest.PartCount)
                            return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status409Conflict));
                        var dispatch = StartDispatch(context, session, deferWork: true);
                        if (!dispatch.IsCompleted)
                            return Reply(new PullProgress(session.NextPart) { Processing = true });
                        await dispatch;
                        response = await ReadInlineReplyAsync(session, context.RequestAborted);
                        return Reply(new PullProgress(session.NextPart, session.ReplyMetadata, session.Error)
                        {
                            IntegrityNotice = session.IntegrityNotice
                        }, response);

                    case PullExchangeProtocol.FetchPart:
                        if (session.Dispatch is not { IsCompletedSuccessfully: true } ||
                            session.Reply is not { Body.Length: > PullSpool.PartBytes } large ||
                            command.Part < 0 || command.Part >= large.Body.Manifest.PartCount)
                            return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status409Conflict));
                        response = await large.Body.ReadPartAsync(command.Part, context.RequestAborted);
                        return Reply(new PullProgress(command.Part), response);

                    case PullExchangeProtocol.FetchSlice:
                        if (command.Offset is not int offset || offset < 0 ||
                            command.SliceLength is not (>= 1 and <= PullExchangeProtocol.MaximumHttpSliceBytes))
                            return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status400BadRequest));
                        if (session.Dispatch is not { IsCompletedSuccessfully: true } ||
                            session.Reply is not { Body.Length: > PullSpool.PartBytes } sliceReply ||
                            command.Part < 0 || command.Part >= sliceReply.Body.Manifest.PartCount)
                            return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status409Conflict));
                        int sliceLength = command.SliceLength.Value;
                        if (offset > sliceReply.Body.Manifest.GetPartLength(command.Part) - sliceLength)
                            return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status400BadRequest));
                        byte[] replyPart = await session.GetReplyPartAsync(sliceReply.Body, command.Part, context.RequestAborted);
                        int nextOffset = offset + sliceLength;
                        long replyPosition = command.Part * PullSpool.PartBytes + nextOffset;
                        if (replyPosition > session.ReplySliceCheckpoint)
                        {
                            if (!lease.Touch())
                                return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status410Gone));
                            session.ReplySliceCheckpoint = replyPosition;
                        }
                        response = replyPart.AsSpan(offset, sliceLength).ToArray();
                        return Reply(new PullProgress(command.Part) { NextOffset = nextOffset }, response);

                    case PullExchangeProtocol.AbortIntegrity when command.Part == -1 &&
                        session.Role == ExchangeProtocol.GatewayRole:
                        if (data.Length is 0 or > PullExchangeProtocol.MaximumIntegrityNoticeBytes || !Ascii.IsValid(data))
                            return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status400BadRequest));
                        using (var sender = CompactJose.ImportSignatureKey(Convert.FromBase64String(allowedPeer.SigningSpki)))
                            PullExchangeProtocol.VerifyIntegrityNotice(Encoding.ASCII.GetString(data), id,
                                PullExchangeProtocol.ResponseIntegrityFailed, sender, session.LocalSigningKeyId);
                        // До прикладной отправки резервируем ID: после снятия сессии
                        // этот ID уже не сможет дойти до приложения. Уже запущенную
                        // операцию удерживает собственная аренда и отменять её нельзя.
                        var aborted = Reply(new PullProgress(session.NextPart));
                        try
                        {
                            if (session.Dispatch is null)
                                replay.TryReserve(session.KeyId, id,
                                    checked(DateTimeOffset.UtcNow.ToUnixTimeSeconds() + settings.MaximumLifetimeSeconds));
                            Guid transferId = Guid.ParseExact(id, "N");
                            setup.OpenJournal(setup.Settings().Load()).Append(DateTimeOffset.UtcNow,
                                ConnectionSource.ObserveTrustedUnixProxy(context), ConnectionOutcome.Rejected,
                                ConnectionRejectionReason.InvalidEnvelope, session.Peer, PullExchangeProtocol.Profile,
                                eventId: transferId == Guid.Empty ? null : transferId);
                        }
                        finally
                        {
                            sessions.Remove(id, session);
                        }
                        return aborted;

                    // Complete закрывает допуск к сессии. HTTPS доставляет этот последний
                    // ответ даже после удаления, тогда как UDP заново проверяет допуск перед отправкой.
                    case PullExchangeProtocol.Complete when command.Part == -1 && !fromUdp:
                        if (session.Dispatch is not { IsCompletedSuccessfully: true } || session.Reply is null && session.Error == 0)
                            return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status409Conflict));
                        var completed = Reply(new PullProgress(session.NextPart));
                        sessions.Remove(id, session);
                        return completed;

                    default:
                        return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status400BadRequest));
                }
            }
            catch (PullLimitException)
            {
                return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status413PayloadTooLarge));
            }
            catch (Exception error) when (IsUnavailable(error))
            {
                return Reply(new PullProgress(session.NextPart, Error: StatusCodes.Status503ServiceUnavailable));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(data);
                CryptographicOperations.ZeroMemory(response);
            }

            IResult Reply(PullProgress progress, byte[]? bytes = null)
            {
                byte[] payload = PullExchangeProtocol.Pack(progress, bytes);
                try
                {
                    return Results.Bytes(PullExchangeProtocol.SealFrame(id, session.Secret, payload,
                        PullExchangeProtocol.ReadNonce(frame)), PullExchangeProtocol.FrameMediaType);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(payload);
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            if (locked)
                session.Gate.Release();
        }
    }

    private static async Task<int> StorePartAsync(Session session, long part, byte[] data, CancellationToken token)
    {
        if (part < 0 || part >= session.Manifest.PartCount || data.Length != session.Manifest.GetPartLength(part))
            return StatusCodes.Status400BadRequest;
        // Последовательный отправитель повторяет только последнюю часть при потере ACK.
        // Более старые и будущие части отвергаем, поэтому размер манифеста не влияет на память сессии.
        if (part > session.NextPart || part < session.NextPart - 1)
            return StatusCodes.Status409Conflict;

        byte[] digest = SHA256.HashData(data);
        if (part < session.NextPart)
            return CryptographicOperations.FixedTimeEquals(digest, session.LastPartDigest)
                ? 0 : StatusCodes.Status409Conflict;

        var upload = session.PendingUpload;
        if (upload is not null && (!CryptographicOperations.FixedTimeEquals(digest, upload.Digest) ||
            !CryptographicOperations.FixedTimeEquals(data.AsSpan(0, upload.Offset), upload.Bytes.AsSpan(0, upload.Offset))))
            return StatusCodes.Status409Conflict;

        // После обрыва номер меняется только тогда, когда зашифрованная часть записана полностью.
        await session.Receiver!.AppendAsync(data, token);
        session.RememberPartDigest(digest);
        session.LastCommittedSlice = upload?.LastSlice;
        session.AdvanceUploadWindow();
        return 0;
    }

    private static async Task<(PullProgress Progress, bool Advanced)> StoreSliceAsync(Session session,
        PullCommand command, byte[] data, CancellationToken token)
    {
        long part = command.Part;
        if (part < 0 || part >= session.Manifest.PartCount || command.Offset is not int offset || offset < 0 ||
            data.Length is 0 or > PullExchangeProtocol.MaximumHttpSliceBytes ||
            command.PartSha256 is not { } sha256 || !IsPartSha256(sha256))
            return (new PullProgress(session.NextPart, Error: StatusCodes.Status400BadRequest), false);

        int length = session.Manifest.GetPartLength(part);
        if (offset > length - data.Length)
            return (new PullProgress(session.NextPart, Error: StatusCodes.Status400BadRequest), false);
        int end = offset + data.Length;
        byte[] digest = Convert.FromHexString(sha256);
        if (part == session.NextPart - 1 && session.LastCommittedSlice is { } committed &&
            committed.Matches(offset, data) && CryptographicOperations.FixedTimeEquals(digest, session.LastPartDigest))
            return (new PullProgress(session.NextPart) { NextOffset = length }, false);
        // Буферизуем только начало следующей части. Её последняя порция
        // может подтвердить запись лишь после фиксации текущей части.
        bool following = session.HttpUploadWindow && part == session.NextPart + 1;
        if (part != session.NextPart && (!following || end == length))
            return (new PullProgress(session.NextPart, Error: StatusCodes.Status409Conflict), false);

        var upload = following ? session.FollowingUpload : session.PendingUpload;
        if (upload is null)
        {
            if (offset != 0)
                return (new PullProgress(session.NextPart, Error: StatusCodes.Status409Conflict), false);
            upload = new PartialUpload(length, digest);
            if (following)
                session.FollowingUpload = upload;
            else
                session.PendingUpload = upload;
        }
        else if (!CryptographicOperations.FixedTimeEquals(digest, upload.Digest))
        {
            return (new PullProgress(session.NextPart, Error: StatusCodes.Status409Conflict), false);
        }

        if (offset > upload.Offset || offset < upload.Offset && end > upload.Offset)
            return (new PullProgress(session.NextPart, Error: StatusCodes.Status409Conflict), false);
        if (offset < upload.Offset)
            return CryptographicOperations.FixedTimeEquals(data, upload.Bytes.AsSpan(offset, data.Length))
                ? (new PullProgress(session.NextPart) { NextOffset = upload.Offset }, false)
                : (new PullProgress(session.NextPart, Error: StatusCodes.Status409Conflict), false);

        data.CopyTo(upload.Bytes, offset);
        var receipt = new SliceReceipt(offset, data.Length, SHA256.HashData(data));
        if (end < length)
        {
            upload.Offset = end;
            upload.LastSlice = receipt;
            return (new PullProgress(session.NextPart) { NextOffset = end }, true);
        }

        try
        {
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(upload.Bytes), upload.Digest))
                return (new PullProgress(session.NextPart, Error: StatusCodes.Status409Conflict), false);
            // Финальная порция подтверждается только после записи целого чанка.
            // Потеря ответа оставляет один хеш порции для точной проверки повтора.
            await session.Receiver!.AppendAsync(upload.Bytes, token);
            session.RememberPartDigest(upload.Digest);
            session.LastCommittedSlice = receipt;
            session.AdvanceUploadWindow();
            return (new PullProgress(session.NextPart) { NextOffset = length }, true);
        }
        finally
        {
            if (ReferenceEquals(session.PendingUpload, upload))
                CryptographicOperations.ZeroMemory(upload.Bytes.AsSpan(offset, data.Length));
        }
    }

    private static int GetStorePartStatus(Session session, PullCommand command)
    {
        long part = command.Part;
        if (part < 0 || part >= session.Manifest.PartCount ||
            command.PartSha256 is not { } sha256 || !IsPartSha256(sha256))
            return StatusCodes.Status400BadRequest;

        if (part == session.NextPart)
            return 0;

        // Две части могут ждать подтверждения одновременно. Номер и хеш
        // читаются под тем же Gate, под которым завершается запись части.
        var expected = (session.NextPart - part) switch
        {
            1 => session.LastPartDigest,
            2 => session.PreviousPartDigest,
            _ => null,
        };
        return expected is not null && CryptographicOperations.FixedTimeEquals(Convert.FromHexString(sha256), expected)
            ? 0 : StatusCodes.Status409Conflict;
    }

    private static bool IsPartSha256(string value) => value.Length == SHA256.HashSizeInBytes * 2 &&
        value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');

    private GatewayTrustEntry? FindAllowedPeer(Session session, IReadOnlySet<string>? wanKeyIds) =>
        trust.Find(session.KeyId, wanKeyIds) is { } entry && string.Equals(entry.Role, session.Role, StringComparison.Ordinal) &&
        entry.Origins.Contains(session.Request.Origin, StringComparer.Ordinal) ? entry : null;

    private static Task<byte[]> ReadInlineReplyAsync(Session session, CancellationToken cancellationToken) =>
        session.Reply is { Body.Length: > 0 and <= PullSpool.PartBytes } result
            ? result.Body.ReadPartAsync(0, cancellationToken)
            : Task.FromResult(Array.Empty<byte>());

    private Task StartDispatch(HttpContext context, Session session, bool deferWork)
    {
        if (session.Dispatch is { } existing)
            return existing;

        var source = ConnectionSource.ObserveTrustedUnixProxy(context);
        var dispatchLease = sessions.TryOpen(session.Manifest.Id) ??
            throw new IOException("Запись передачи BlockPost больше не доступна.");

        // Под Gate закрепляем одну задачу с собственной арендой. Status отвечает,
        // пока проверка тела и вызов приложения идут независимо от этого HTTP-запроса.
        return session.Dispatch = deferWork
            ? Task.Run(() => DispatchAsync(source, session, dispatchLease))
            : DispatchAsync(source, session, dispatchLease);
    }

    private async Task WaitForInlineDispatchAsync(HttpContext context, Session session)
    {
        try
        {
            // Для небольшого запроса сохраняем быстрый ответ в Offer.
            await StartDispatch(context, session, deferWork: false).WaitAsync(InlineDispatchWait, context.RequestAborted);
        }
        catch (TimeoutException)
        {
            // Если ответ ещё готовится, отправитель получит его через Status.
        }
    }

    private async Task DispatchAsync(ConnectionSource source, Session session, PullTransferTable<Session>.Lease lease)
    {
        using var ownedLease = lease;
        using var phaseDeadline = new CancellationTokenSource(PullExchangeProtocol.ProcessingDeadline);
        PullSpoolBlob body;
        try
        {
            body = session.Receiver!.Complete();
        }
        catch (InvalidDataException)
        {
            session.Error = StatusCodes.Status400BadRequest;
            // Диск освобождаем сразу. Запись передачи хранит только готовый отказ,
            // чтобы потерянный ответ Status можно было запросить повторно.
            session.Receiver!.Dispose();
            using var keys = setup.Keys().Load();
            session.IntegrityNotice = PullExchangeProtocol.SignIntegrityNotice(session.Manifest.Id,
                PullExchangeProtocol.RequestIntegrityFailed, keys.SigningKey, session.KeyId);
            return;
        }

        using var uploaded = body;
        using var input = uploaded.OpenRead();
        try
        {
            var request = session.Request;
            using var message = upstream.Prepare(request.Origin, request.Target, request.Method, request.Headers,
                input, uploaded.Length);
            // Резервирование переживает процесс. Отключение клиента после этой точки
            // влияет только на ответ, поэтому backend работает до собственного предела.
            if (!replay.TryReserve(session.KeyId, session.Manifest.Id,
                    checked(DateTimeOffset.UtcNow.ToUnixTimeSeconds() + settings.MaximumLifetimeSeconds)))
            {
                session.Error = StatusCodes.Status409Conflict;
                return;
            }
            session.Error = StatusCodes.Status502BadGateway;
            setup.OpenJournal(setup.Settings().Load()).Append(DateTimeOffset.UtcNow,
                source, ConnectionOutcome.Allowed,
                peer: session.Peer, protectionProfile: PullExchangeProtocol.Profile);
            session.Reply = await upstream.SendForPullAsync(message, spool, session.MaximumResponseBytes, timeout,
                () => lease.Touch(), phaseDeadline.Token);
            session.Error = 0;
        }
        catch (Exception error) when (error is HttpRequestException or OperationCanceledException ||
            IsInvalidMessage(error) || IsUnavailable(error))
        {
            // После резервирования не заменяем неизвестный результат ошибкой входного тела.
            // В частности, слишком большой ответ не отменяет уже выполненную операцию.
            if (session.Error == 0)
                session.Error = IsInvalidMessage(error) ? StatusCodes.Status400BadRequest : StatusCodes.Status503ServiceUnavailable;
        }
    }

    private IResult Block(HttpContext context, VerifiedConnectionPeer peer)
    {
        try
        {
            setup.OpenJournal(setup.Settings().Load()).Append(DateTimeOffset.UtcNow,
                ConnectionSource.ObserveTrustedUnixProxy(context), ConnectionOutcome.Blocked,
                ConnectionRejectionReason.Blocklisted, peer, PullExchangeProtocol.Profile);
        }
        finally
        {
            context.Abort();
        }
        return Results.Empty;
    }

    private static async Task<byte[]> ReadBodyAsync(Stream source, int limit, CancellationTokenSource deadline,
        TimeSpan idleTimeout)
    {
        using var data = new MemoryStream();
        byte[] buffer = new byte[8192];
        while (true)
        {
            int remaining = Math.Min(buffer.Length, limit - (int)data.Length + 1);
            int count = await source.ReadAsync(buffer.AsMemory(0, remaining), deadline.Token);
            if (count == 0)
                return data.ToArray();
            // Медленная активная линия не считается зависшей, пока приходят новые байты.
            deadline.CancelAfter(idleTimeout);
            if (data.Length + count > limit)
                throw new PullLimitException("Сообщение передачи BlockPost превышает лимит.");
            data.Write(buffer, 0, count);
        }
    }

    private static bool IsInvalidMessage(Exception error) =>
        error is FormatException or JsonException or CryptographicException or ArgumentException or InvalidDataException;

    private static bool IsUnavailable(Exception error) =>
        error is InstallationStateException or IOException or UnauthorizedAccessException or InvalidOperationException;

    private sealed record SliceReceipt(int Offset, int Length, byte[] Digest)
    {
        public bool Matches(int offset, ReadOnlySpan<byte> data) => offset == Offset && data.Length == Length &&
            CryptographicOperations.FixedTimeEquals(SHA256.HashData(data), Digest);
    }

    private sealed class PartialUpload(int length, byte[] digest)
    {
        public byte[] Bytes { get; } = new byte[length];
        public byte[] Digest { get; } = digest;
        public int Offset { get; set; }
        public SliceReceipt? LastSlice { get; set; }
    }

    private sealed class Session(string keyId, string role, VerifiedConnectionPeer peer, PullRequest request,
        PullManifest manifest, long? maximumResponseBytes, bool fromWan, string localSigningKeyId) : IDisposable
    {
        public string KeyId { get; } = keyId;
        public string Role { get; } = role;
        public VerifiedConnectionPeer Peer { get; } = peer;
        public PullRequest Request { get; } = request;
        public PullManifest Manifest { get; } = manifest;
        public long? MaximumResponseBytes { get; } = maximumResponseBytes;
        public bool FromWan { get; } = fromWan;
        public string LocalSigningKeyId { get; } = localSigningKeyId;
        public byte[] Secret { get; } = RandomNumberGenerator.GetBytes(32);
        public SemaphoreSlim Gate { get; } = new(1, 1);
        public byte[] LastPartDigest { get; } = new byte[SHA256.HashSizeInBytes];
        public byte[] PreviousPartDigest { get; } = new byte[SHA256.HashSizeInBytes];
        public PullSpoolReceiver? Receiver { get; set; }
        public Task? Dispatch { get; set; }
        public long NextPart => Receiver?.NextPart ?? 0;
        public int Error { get; set; }
        public string? IntegrityNotice { get; set; }
        public PullUpstreamReply? Reply { get; set; }
        public bool HttpUploadWindow { get; set; }
        public PartialUpload? PendingUpload { get; set; }
        public PartialUpload? FollowingUpload { get; set; }
        public SliceReceipt? LastCommittedSlice { get; set; }
        public long ReplySliceCheckpoint { get; set; }
        private long cachedReplyPartIndex = -1;
        private byte[]? cachedReplyPart;
        public PullReply? ReplyMetadata => Reply is { } result
            ? new PullReply(result.StatusCode, result.Headers, result.Body.Manifest)
            : null;

        public bool Matches(string sender, string senderRole, PullRequest other, PullManifest offered) =>
            KeyId == sender && Role == senderRole && Manifest == offered && Request.Origin == other.Origin &&
            Request.Target == other.Target && Request.Method == other.Method &&
            Request.Headers.AsSpan().SequenceEqual(other.Headers);

        public void RememberPartDigest(ReadOnlySpan<byte> digest)
        {
            LastPartDigest.CopyTo(PreviousPartDigest, 0);
            digest.CopyTo(LastPartDigest);
        }

        public void AdvanceUploadWindow()
        {
            // Позиция хранилища уже сдвинулась. Принятые порции следующей
            // части остаются доступны для записи и сверки повторов.
            if (PendingUpload is { } upload)
                CryptographicOperations.ZeroMemory(upload.Bytes);
            PendingUpload = FollowingUpload;
            FollowingUpload = null;
        }

        public async Task<byte[]> GetReplyPartAsync(PullSpoolBlob body, long part, CancellationToken token)
        {
            if (cachedReplyPart is not null && cachedReplyPartIndex == part)
                return cachedReplyPart;

            if (cachedReplyPart is not null)
            {
                CryptographicOperations.ZeroMemory(cachedReplyPart);
                cachedReplyPart = null;
            }
            cachedReplyPart = await body.ReadPartAsync(part, token);
            cachedReplyPartIndex = part;
            return cachedReplyPart;
        }

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(Secret);
            CryptographicOperations.ZeroMemory(LastPartDigest);
            CryptographicOperations.ZeroMemory(PreviousPartDigest);
            if (PendingUpload is { } pending)
                CryptographicOperations.ZeroMemory(pending.Bytes);
            if (FollowingUpload is { } following)
                CryptographicOperations.ZeroMemory(following.Bytes);
            if (cachedReplyPart is not null)
                CryptographicOperations.ZeroMemory(cachedReplyPart);
            Gate.Dispose();
            try { Receiver?.Dispose(); }
            finally { Reply?.Body.Dispose(); }
        }
    }
}
