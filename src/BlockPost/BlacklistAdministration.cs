using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace BlockPost;

public static class BlacklistAdministration
{
    public const string PolicyName = "BlockPost.ManageTrust";
    private const string Prefix = "/admin/blacklist";
    private const int MaxFormBytes = BlacklistKeys.MaximumImportBytes + 16 * 1024;

    public static IEndpointRouteBuilder MapBlockPostBlacklist(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapBlockPostBlacklist(context => context.RequestServices.GetRequiredService<BlacklistStore>());

    public static IEndpointRouteBuilder MapBlockPostBlacklist(this IEndpointRouteBuilder endpoints,
        Func<HttpContext, BlacklistStore?> openStore)
    {
        var admin = endpoints.MapGroup(Prefix).RequireAuthorization(PolicyName);
        admin.MapGet("", (HttpContext context, IAntiforgery antiforgery, int? page) => openStore(context) is { } store
            ? Page(context, store, antiforgery, page ?? 0) : Results.StatusCode(StatusCodes.Status503ServiceUnavailable));
        admin.MapPost("/add", async (HttpContext context, IAntiforgery antiforgery) => openStore(context) is { } store
            ? await AddAsync(context, store, antiforgery, import: false) : Results.StatusCode(StatusCodes.Status503ServiceUnavailable));
        admin.MapPost("/import", async (HttpContext context, IAntiforgery antiforgery) => openStore(context) is { } store
            ? await AddAsync(context, store, antiforgery, import: true) : Results.StatusCode(StatusCodes.Status503ServiceUnavailable));
        return endpoints;
    }

    private static async Task<IResult> AddAsync(HttpContext context, BlacklistStore store,
        IAntiforgery antiforgery, bool import)
    {
        var request = context.Request;
        if (!request.HasFormContentType)
            return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
        if (request.ContentLength > MaxFormBytes)
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit &&
            (limit.MaxRequestBodySize is null || limit.MaxRequestBodySize > MaxFormBytes))
            limit.MaxRequestBodySize = MaxFormBytes;
        context.Features.Set<IFormFeature>(new FormFeature(request, new FormOptions
        {
            ValueCountLimit = 4,
            ValueLengthLimit = 1024,
            MultipartBodyLengthLimit = BlacklistKeys.MaximumImportBytes,
            MultipartHeadersLengthLimit = 2048,
            MultipartBoundaryLengthLimit = 128
        }));
        try
        {
            await antiforgery.ValidateRequestAsync(context);
            var form = await request.ReadFormAsync(context.RequestAborted);
            string[] keys;
            if (import)
            {
                if (form.Files.Count != 1 || form.Files[0].Name != "keys")
                    throw new FormatException("Выберите один TXT-файл.");
                await using var stream = form.Files[0].OpenReadStream();
                keys = await BlacklistKeys.ReadImportAsync(stream, context.RequestAborted);
                if (keys.Length == 0)
                    throw new FormatException("В файле нет ключей.");
            }
            else
            {
                if (form.Files.Count != 0 || !form.TryGetValue("key", out var input) || input.Count != 1)
                    throw new FormatException("Укажите один открытый ключ или отпечаток.");
                keys = [BlacklistKeys.Normalize(input[0] ?? "")];
            }

            context.RequestAborted.ThrowIfCancellationRequested();
            int inserted = store.Add(keys);
            return Page(context, store, antiforgery, 0, $"Добавлено: {inserted}. Уже в списке: {keys.Length - inserted}.");
        }
        catch (AntiforgeryValidationException)
        {
            return Results.BadRequest("Обновите страницу и повторите действие.");
        }
        catch (FormatException error)
        {
            return Page(context, store, antiforgery, 0, error.Message, StatusCodes.Status400BadRequest);
        }
        catch (BadHttpRequestException error) when (error.StatusCode == StatusCodes.Status413PayloadTooLarge)
        {
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        }
        catch (InvalidDataException)
        {
            return Results.BadRequest("Форма не прочитана. Размер TXT ограничен 256 КиБ.");
        }
        catch (SqliteException error) when (error.IsBusy)
        {
            return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
        }
    }

    private static IResult Page(HttpContext context, BlacklistStore store, IAntiforgery antiforgery,
        int page, string? notice = null, int status = StatusCodes.Status200OK)
    {
        if (page is < 0 or > 100_000) return Results.BadRequest("Недопустимый номер страницы.");
        var tokens = antiforgery.GetAndStoreTokens(context);
        string path = Escape(context.Request.PathBase + Prefix);
        string token = $"""<input type="hidden" name="{Escape(tokens.FormFieldName)}" value="{Escape(tokens.RequestToken ?? "")}">""";
        var rows = new StringBuilder();
        var entries = store.List(page);
        foreach (var entry in entries)
        {
            rows.Append("<tr><td><code>").Append(Escape(entry.Fingerprint)).Append("</code></td><td>")
                .Append(entry.AddedAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture))
                .Append("</td></tr>");
        }
        if (entries.Length == 0) rows.Append("<tr><td colspan=\"2\">На этой странице нет записей.</td></tr>");
        var navigation = new StringBuilder();
        if (page > 0) navigation.Append($"""<a href="{path}?page={page - 1}">Предыдущая</a> """);
        if (entries.Length == 100 && page < 100_000) navigation.Append($"""<a href="{path}?page={page + 1}">Следующая</a>""");
        var feedback = notice is null ? "" : $"""<p role="status">{Escape(notice)}</p>""";
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
        return Results.Content($$"""
            <!doctype html>
            <html lang="ru">
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>BlockPost · Блэклист</title>
            <style>
            body{font:16px system-ui,sans-serif;margin:2.5rem auto;max-width:62rem;padding:0 1rem;color:#17212b}
            section,table{margin:1.5rem 0} form{display:flex;flex-wrap:wrap;gap:.6rem;align-items:center}
            input,button{font:inherit;padding:.45rem} input[type=text]{flex:1;min-width:13rem}
            table{width:100%;border-collapse:collapse} th,td{text-align:left;padding:.65rem;border-bottom:1px solid #cbd5df}
            code{overflow-wrap:anywhere} nav a{margin-right:1rem}
            </style>
            <main>
              <h1>Блэклист отправителей</h1>
              <p><a href="/admin">В админку</a> · <a href="/admin/journal?outcome=Blocked">Заблокированные подключения</a></p>
              <p>Блокировка имеет приоритет над доверием и обучением.</p>
              {{feedback}}
              <section>
                <h2>Добавить ключ</h2>
                <form action="{{path}}/add" method="post">
                  {{token}}
                  <label for="key">Ключ или отпечаток</label>
                  <input id="key" name="key" type="text" maxlength="512" required>
                  <button type="submit">Заблокировать</button>
                </form>
              </section>
              <section>
                <h2>Импортировать TXT</h2>
                <p>Один ключ или отпечаток на строку. Формат UTF-8, до 256 КиБ и 4096 строк.</p>
                <form action="{{path}}/import" method="post" enctype="multipart/form-data">
                  {{token}}
                  <label for="keys">Файл</label>
                  <input id="keys" name="keys" type="file" accept=".txt,text/plain" required>
                  <button type="submit">Импортировать</button>
                </form>
              </section>
              <table>
                <thead><tr><th>Отпечаток SHA-256</th><th>Добавлен UTC</th></tr></thead>
                <tbody>{{rows}}</tbody>
              </table>
              <nav aria-label="Страницы списка">{{navigation}}</nav>
            </main>
            </html>
            """, "text/html; charset=utf-8", statusCode: status);
    }

    private static string Escape(string value) => HtmlEncoder.Default.Encode(value);
}
