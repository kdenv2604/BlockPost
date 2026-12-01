using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace BlockPost;

public sealed class BlockedSenderGate(BlacklistStore store, ILogger<BlockedSenderGate> logger)
{
    /// <summary>Проверяет канонический DER SPKI, экспортированный проверкой подлинности отправителя.</summary>
    public bool AbortIfBlocked(HttpContext context, ReadOnlySpan<byte> verifiedSpki)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (verifiedSpki.IsEmpty)
            throw new ArgumentException("Требуется проверенный открытый ключ отправителя.", nameof(verifiedSpki));
        if (context.Response.HasStarted)
            throw new InvalidOperationException("Проверка блэклиста должна предшествовать отправке ответа.");

        var fingerprint = BlacklistKeys.FromVerifiedSpki(verifiedSpki);
        if (!store.Contains(fingerprint))
            return false;

        // Принимающая сторона завершает запрос до записи статуса и тела.
        context.Abort();
        logger.LogWarning("Запрос заблокирован для ключа {Fingerprint}.", fingerprint);
        return true;
    }
}
