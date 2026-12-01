using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Http;

namespace BlockPost.Installation;

public static class InstallationAdministration
{
    /// <summary>Показывает состояние на внутреннем интерфейсе настройки.</summary>
    public static IResult RenderStartupStatus(HttpContext context, InstallationStartupStatus status)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(status);

        var (title, details) = status.Mode switch
        {
            InstallationStartupMode.SetupRequired => ("Первичная настройка",
                "Подтвердите создание нового экземпляра на хосте BlockPost. Если это существующий узел, восстановите его карточку установки и том из резервной копии."),
            InstallationStartupMode.SetupInProgress => ("Продолжение настройки",
                "Продолжите настройку этого экземпляра. Если данные уже подготовлены, завершите проверку установки."),
            InstallationStartupMode.Ready => ("Установка настроена",
                "Для управления BlockPost войдите в админку под своей учётной записью."),
            _ => ("Требуется восстановление", RecoveryDetails(status.Failure)),
        };

        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers["Content-Security-Policy"] = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'";
        return Results.Content($$"""
            <!doctype html>
            <html lang="ru">
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>BlockPost · {{HtmlEncoder.Default.Encode(title)}}</title>
            <main>
              <h1>{{HtmlEncoder.Default.Encode(title)}}</h1>
              <p>{{HtmlEncoder.Default.Encode(details)}}</p>
            </main>
            </html>
            """, "text/html; charset=utf-8");
    }

    private static string RecoveryDetails(InstallationFailure? failure) => failure switch
    {
        InstallationFailure.MissingDataRecord or InstallationFailure.StorageMismatch =>
            "Подключите том этого экземпляра или восстановите его из резервной копии.",
        InstallationFailure.MissingHostRecord or InstallationFailure.StorageNotEmpty or InstallationFailure.InvalidHostRecord =>
            "Проверьте карточку установки на хосте и её соответствие подключённому тому.",
        InstallationFailure.StateValidationFailed =>
            "Не удалось проверить учётные записи или ключи. Восстановите обязательные данные из резервной копии.",
        _ => "Проверьте доступность и состояние карточки установки и тома на хосте.",
    };
}
