using System.Text.Encodings.Web;
using BlockPost.Exchange;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http.Features;

internal static class ClientProfilePages
{
    private const string Path = "/admin/client-profiles";
    private const int MaximumProfileBytes = 8192;

    public static void Map(WebApplication app, ServerSetup setup, GatewayExchangeSettings settings, Func<bool> isReady)
    {
        var routes = settings.HttpRoutes.Select(route => (Value: "h:" + route.Origin, Label: route.Origin))
            .Concat(settings.TcpRoutes.Select(route => (Value: "t:" + route.Name, Label: "TCP " + route.Name)))
            .ToArray();
        var allowed = routes.Select(route => route.Value).ToHashSet(StringComparer.Ordinal);
        var html = HtmlEncoder.Default;
        string checkboxes = string.Concat(routes.Select(route =>
            $"""<p><label><input type="checkbox" name="route" value="{html.Encode(route.Value)}"> {html.Encode(route.Label)}</label></p>"""));

        app.MapGet(Path, (HttpContext context, IAntiforgery csrf) =>
        {
            if (!isReady())
                return Unavailable(context);
            return AdminPages.Page(context, "Профиль BlockPost_client", $$"""
                <p><a href="/admin">В админку</a> · <a href="/admin/trust">Ручной допуск</a></p>
                <p>Общий профиль содержит адрес шлюза и выбранные маршруты. Допуск каждого устройства оформляется отдельно.</p>
                <form method="post" action="{{Path}}">
                    {{AdminPages.Token(context, csrf)}}
                    <p><label>Внешний URL обмена <input type="url" name="endpoint" maxlength="1024"
                        placeholder="https://gateway.example/blockpost/v1/exchange" required></label></p>
                    <p><label><input type="checkbox" name="allowHttp" value="yes"> HTTP разрешён на тестовом стенде</label></p>
                    <fieldset><legend>Маршруты профиля</legend>{{checkboxes}}</fieldset>
                    <button type="submit">Скачать профиль</button>
                </form>
                """);
        }).RequireAuthorization();

        app.MapPost(Path, async (HttpContext context, IAntiforgery csrf) =>
        {
            if (!context.Request.HasFormContentType)
                return Results.BadRequest();
            context.Features.Set<IFormFeature>(new FormFeature(context.Request, new FormOptions
            {
                ValueCountLimit = routes.Length + 3,
                ValueLengthLimit = 4096,
                KeyLengthLimit = 128,
            }));
            if (!await csrf.IsRequestValidAsync(context))
                return Results.BadRequest();
            var form = await context.Request.ReadFormAsync(context.RequestAborted);
            var testHttp = form["allowHttp"];
            if (form["endpoint"].Count != 1 || form["endpoint"][0] is not { Length: > 0 and <= 1024 } address ||
                testHttp.Count > 1 || (testHttp.Count == 1 && testHttp[0] != "yes") ||
                !Uri.TryCreate(address, UriKind.Absolute, out var endpoint) || !endpoint.IsWellFormedOriginalString() ||
                endpoint.HostNameType is not (UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6) ||
                endpoint.Scheme != Uri.UriSchemeHttps && !(testHttp.Count == 1 && endpoint.Scheme == Uri.UriSchemeHttp) ||
                endpoint.UserInfo.Length != 0 || endpoint.Query.Length != 0 || endpoint.Fragment.Length != 0 ||
                endpoint.AbsolutePath is not ("/blockpost/v1/exchange" or "/zvk"))
                return Results.BadRequest("Укажите внешний HTTPS-адрес с путём /blockpost/v1/exchange или /zvk. HTTP разрешается только для тестового стенда.");
            if (form["route"].Count == 0 || form["route"].Any(route => route is null || !allowed.Contains(route)))
                return Results.BadRequest("Выберите хотя бы один настроенный маршрут.");
            if (!isReady())
                return Unavailable(context);

            var selected = form["route"].Select(route => route!).ToHashSet(StringComparer.Ordinal);
            try
            {
                using var keys = setup.Keys().Load();
                // В профиль попадают только внешние идентификаторы маршрутов и открытые ключи.
                byte[] profile = CompactJose.Serialize(new
                {
                    formatVersion = 1,
                    name = setup.Settings().Load().Name,
                    endpoint = endpoint.AbsoluteUri,
                    allowHttpOnTestStand = endpoint.Scheme == Uri.UriSchemeHttp,
                    gatewaySigningSpki = Convert.ToBase64String(keys.ExportSigningSpki()),
                    gatewayEncryptionSpki = Convert.ToBase64String(keys.ExportEncryptionSpki()),
                    allowedOrigins = settings.HttpRoutes.Where(route => selected.Contains("h:" + route.Origin))
                        .Select(route => route.Origin).ToArray(),
                    tcpRoutes = settings.TcpRoutes.Where(route => selected.Contains("t:" + route.Name))
                        .Select(route => route.Name).ToArray(),
                    settings.MaximumEnvelopeBytes,
                    settings.MaximumBodyBytes,
                    // Квота локального spool не ограничивает размер отдельного тела у клиента.
                    maximumPullBodyBytes = (long?)null,
                    settings.MaximumLifetimeSeconds,
                    settings.UpstreamTimeoutSeconds,
                    settings.MaximumTunnelHandshakeBytes,
                });
                if (profile.Length > MaximumProfileBytes)
                    return Results.BadRequest("Профиль слишком большой. Сократите список маршрутов.");

                context.Response.Headers.CacheControl = "no-store";
                context.Response.Headers["X-Content-Type-Options"] = "nosniff";
                return Results.File(profile, "application/json", "blockpost-profile.json");
            }
            catch (IOException) { return Unavailable(context); }
        }).RequireAuthorization();
    }

    private static IResult Unavailable(HttpContext context) => AdminPages.Page(context, "Профиль BlockPost_client",
        "<p>Экспорт доступен после настройки защищённого обмена.</p><p><a href=\"/admin\">В админку</a></p>",
        StatusCodes.Status503ServiceUnavailable);
}
