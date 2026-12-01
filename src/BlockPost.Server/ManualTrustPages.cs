using System.Security.Cryptography;
using System.Text.Encodings.Web;
using BlockPost.Exchange;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http.Features;

internal static class ManualTrustPages
{
    private const string Path = "/admin/trust";

    public static void Map(WebApplication app, GatewayExchangeSettings config, Func<GatewayTrustRegistry?> openRegistry)
    {
        var routes = config.HttpRoutes.Select(route => (Value: "h:" + route.Origin, Label: route.Origin))
            .Concat(config.TcpRoutes.Select(route => (Value: "t:" + route.Name, Label: "TCP " + route.Name)))
            .ToArray();
        var allowed = routes.Select(route => route.Value).ToHashSet(StringComparer.Ordinal);
        string checkboxes = string.Concat(routes.Select(route =>
            $"""<p><label><input type="checkbox" name="route" value="{Escape(route.Value)}"> {Escape(route.Label)}</label></p>"""));

        app.MapGet(Path, (HttpContext context, IAntiforgery csrf) =>
        {
            if (openRegistry() is null)
                return Unavailable(context);
            string confirmation = context.Request.Query["added"] == "1" ? "<p>Допуск сохранён.</p>" : "";
            return AdminPages.Page(context, "Ручной допуск", $$"""
                <p><a href="/admin">В админку</a> · <a href="/admin/learning">Обучение</a></p>
                {{confirmation}}
                <form method="post" action="{{Path}}">
                    {{AdminPages.Token(context, csrf)}}
                    <p><label>Открытый ключ подписи P-256 в Base64 <textarea name="key" maxlength="512" required></textarea></label></p>
                    <p><label>Имя <input name="name" maxlength="128"></label></p>
                    <p><label>Роль <select name="role" required><option value="">Выберите роль</option>
                      <option value="client">Клиент</option><option value="gateway">Шлюз</option></select></label></p>
                    <fieldset><legend>Разрешённые маршруты</legend>{{checkboxes}}</fieldset>
                    <button type="submit">Выдать допуск</button>
                </form>
                """);
        }).RequireAuthorization();

        app.MapPost(Path, async (HttpContext context, IAntiforgery csrf) =>
        {
            if (!context.Request.HasFormContentType)
                return Results.BadRequest();
            // В этом обработчике на каждый разрешённый маршрут приходится отдельное поле формы.
            context.Features.Set<IFormFeature>(new FormFeature(context.Request, new FormOptions
            {
                ValueCountLimit = routes.Length + 4,
                ValueLengthLimit = 4096,
                KeyLengthLimit = 128,
            }));
            if (!await csrf.IsRequestValidAsync(context))
                return Results.BadRequest();
            var form = await context.Request.ReadFormAsync(context.RequestAborted);
            if (form["key"].Count != 1 || form["role"].Count != 1 || form["name"].Count != 1 ||
                form["key"][0] is not { } spki || form["role"][0] is not { } role ||
                form["route"].Count == 0 || form["route"].Any(route => route is null || !allowed.Contains(route)))
                return Results.BadRequest("Укажите открытый ключ, роль и хотя бы один настроенный маршрут.");
            if (openRegistry() is not { } registry)
                return Unavailable(context);

            var selected = form["route"].Select(route => route!).Distinct(StringComparer.Ordinal).ToArray();
            var entry = new GatewayTrustEntry(spki.Trim(), role,
                selected.Where(route => route.StartsWith("h:", StringComparison.Ordinal)).Select(route => route[2..]).ToArray(),
                string.IsNullOrWhiteSpace(form["name"][0]) ? null : form["name"][0]!.Trim(),
                selected.Where(route => route.StartsWith("t:", StringComparison.Ordinal)).Select(route => route[2..]).ToArray());
            try
            {
                return registry.AddManually(entry)
                    ? Results.LocalRedirect(Path + "?added=1")
                    : Results.Conflict("Ключ уже добавлен или внесён в блэклист.");
            }
            catch (Exception error) when (error is InvalidDataException or FormatException or ArgumentException or CryptographicException)
            {
                return Results.BadRequest("Проверьте открытый ключ, роль и маршруты.");
            }
            catch (IOException) { return Unavailable(context); }
        }).RequireAuthorization();
    }

    private static IResult Unavailable(HttpContext context) => AdminPages.Page(context, "Ручной допуск",
        "<p>База допуска пока недоступна.</p><p><a href=\"/admin\">В админку</a></p>", StatusCodes.Status503ServiceUnavailable);

    private static string Escape(string value) => HtmlEncoder.Default.Encode(value);
}
