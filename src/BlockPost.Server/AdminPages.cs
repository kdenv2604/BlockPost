using System.Security.Claims;
using System.Net;
using System.Globalization;
using System.Text.Encodings.Web;
using System.Threading.RateLimiting;
using BlockPost;
using BlockPost.Installation;
using BlockPost.Audit;
using BlockPost.Administration;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.RateLimiting;

internal static partial class AdminPages
{
    private const string TransferLimitPath = "/admin/transfer-limit";
    private const string Scheme = CookieAuthenticationDefaults.AuthenticationScheme;
    private const string InstallationClaim = "blockpost-installation";
    private const string StampClaim = "blockpost-credential-stamp";
    private const string LearningPath = "/admin/learning";

    public static void Configure(WebApplicationBuilder builder, ServerSetup setup, int loginLimit, TimeSpan sessionLifetime)
    {
        builder.Services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());
        builder.Services.Configure<FormOptions>(options =>
        {
            options.ValueCountLimit = 5;
            options.ValueLengthLimit = 4096;
            options.KeyLengthLimit = 128;
        });
        builder.Services.AddAntiforgery(options => options.Cookie.SameSite = SameSiteMode.Strict);
        builder.Services.AddAuthentication(Scheme).AddCookie(options =>
        {
            options.LoginPath = "/admin";
            options.Cookie.Name = "BlockPost.Admin";
            options.Cookie.Path = "/admin";
            options.Cookie.HttpOnly = true;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.ExpireTimeSpan = sessionLifetime;
            options.SlidingExpiration = false;
            options.Events.OnValidatePrincipal = context =>
            {
                try
                {
                    var id = ReadIdentity(setup);
                    var user = context.Principal?.Identity?.Name;
                    var stamp = user is null || id is null ? null : setup.Accounts(id.Value).GetSecurityStamp(user);
                    if (id is not null && stamp is not null)
                        setup.AdminDirectory(id.Value).EnsureMigrated();
                    if (id is null || stamp is null ||
                        context.Principal?.FindFirstValue(InstallationClaim) != id.Value.ToString("D") ||
                        context.Principal?.FindFirstValue(StampClaim) != stamp.Value.ToString("D"))
                        context.RejectPrincipal();
                }
                catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or InvalidOperationException
                    or ArgumentException or System.Security.Cryptography.CryptographicException)
                {
                    context.RejectPrincipal();
                }
                return Task.CompletedTask;
            };
        });
        builder.Services.AddAuthorization(options => options.AddPolicy(BlacklistAdministration.PolicyName,
            policy => policy.RequireAuthenticatedUser()));
        builder.Services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.AddFixedWindowLimiter("admin-login", limiter =>
            {
                limiter.PermitLimit = loginLimit;
                limiter.Window = TimeSpan.FromMinutes(1);
                limiter.QueueLimit = 0;
            });
        });
    }

    public static void Map(WebApplication app, ServerSetup setup, Action<string, Guid> validateInstalledState,
        Func<LearningStore?>? openLearningStore = null, Func<TransferLimits?>? openTransferLimits = null)
    {
        app.UseRouting();
        app.UseRateLimiter();
        app.UseAuthentication();
        app.Use(async (context, next) =>
        {
            if (context.User.Identity is { IsAuthenticated: true, Name: { } name } &&
                context.Request.Path.StartsWithSegments("/admin"))
            {
                try
                {
                    var installation = ReadIdentity(setup);
                    if (installation is null || !AdminAccess.IsAllowed(context.Request.Path.Value ?? "",
                        setup.AdminDirectory(installation.Value).IsSuper(name)))
                    {
                        context.Response.StatusCode = StatusCodes.Status403Forbidden;
                        return;
                    }
                }
                catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
                    InvalidOperationException or ArgumentException or System.Security.Cryptography.CryptographicException)
                {
                    context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                    return;
                }
            }
            await next(context);
        });
        app.UseAuthorization();
        MapAdmins(app, setup);
        app.MapGet("/", () => Results.LocalRedirect("/admin"));
        app.MapGet("/admin", (HttpContext context, IAntiforgery csrf) =>
            Home(context, csrf, setup, validateInstalledState, openLearningStore is not null,
                openTransferLimits is not null));
        app.MapPost("/admin/login", (HttpContext context, IAntiforgery csrf) => Login(context, csrf, setup))
            .RequireRateLimiting("admin-login");
        app.MapPost("/admin/logout", async (HttpContext context, IAntiforgery csrf) =>
        {
            if (!await csrf.IsRequestValidAsync(context))
                return Results.BadRequest();
            await context.SignOutAsync(Scheme);
            return Results.LocalRedirect("/admin");
        }).RequireAuthorization();
        app.MapPost("/admin/settings", async (HttpContext context, IAntiforgery csrf) =>
        {
            if (!await csrf.IsRequestValidAsync(context))
                return Results.BadRequest();
            if (!CanConfigure(setup))
                return Results.Conflict("Требуется активная первичная настройка.");
            var form = await context.Request.ReadFormAsync(context.RequestAborted);
            if (form["name"].Count != 1 || form["address"].Count != 1 || form["timeZone"].Count != 1)
                return Results.BadRequest("Укажите имя, адрес и часовой пояс узла.");
            try
            {
                var settings = new NodeSettings(form["name"].ToString(), form["address"].ToString(), form["timeZone"].ToString());
                setup.OpenJournal(settings);
                setup.Settings().Save(settings);
            }
            catch (Exception error) when (error is ArgumentException or InvalidDataException or TimeZoneNotFoundException
                or InvalidTimeZoneException or InvalidOperationException)
            {
                return Results.BadRequest("Проверьте имя, адрес, часовой пояс узла и каталог журнала.");
            }
            return Results.LocalRedirect("/admin");
        }).RequireAuthorization();
        app.MapPost("/admin/keys", async (HttpContext context, IAntiforgery csrf) =>
        {
            if (!await csrf.IsRequestValidAsync(context))
                return Results.BadRequest();
            var form = await context.Request.ReadFormAsync(context.RequestAborted);
            if (form["confirm"].Count != 1 || form["confirm"][0] != "yes")
                return Results.BadRequest("Подтвердите создание ключей.");
            // Готовая установка не должна незаметно получить новый комплект ключей
            // при потере файла. Создание разрешено только во время настройки.
            if (!CanConfigure(setup))
                return Results.Conflict("Требуется активная первичная настройка.");
            setup.Settings().Load();
            using var keys = setup.Keys().CreateOrLoad();
            return Results.LocalRedirect("/admin");
        }).RequireAuthorization();
        app.MapGet("/admin/keys/public", (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            try
            {
                using var keys = setup.Keys().Load();
                return Results.Json(new
                {
                    signingSpki = Convert.ToBase64String(keys.ExportSigningSpki()),
                    encryptionSpki = Convert.ToBase64String(keys.ExportEncryptionSpki()),
                    keys.SigningFingerprint,
                    keys.EncryptionFingerprint,
                });
            }
            catch (FileNotFoundException) { return Results.NotFound(); }
        }).RequireAuthorization();
        app.MapGet("/admin/journal", (HttpContext context, DateOnly? date, string? ip, string? peer, string? key,
            DateTimeOffset? fromUtc, DateTimeOffset? beforeUtc, string? outcome, long? offset) =>
            Journal(context, setup, date, ip, peer, key, fromUtc, beforeUtc, outcome, offset ?? 0)).RequireAuthorization();
        if (openLearningStore is not null)
        {
            app.MapGet(LearningPath, (HttpContext context, IAntiforgery csrf, int? page) =>
                Learning(context, csrf, openLearningStore, page ?? 0)).RequireAuthorization();
            app.MapGet(LearningPath + "/keys.json", (HttpContext context, IAntiforgery csrf, int? page) =>
                Learning(context, csrf, openLearningStore, page ?? 0, export: true)).RequireAuthorization();
            app.MapGet("/admin/learning-control", (HttpContext context, IAntiforgery csrf) =>
                LearningControl(context, csrf, openLearningStore)).RequireAuthorization();
            app.MapPost("/admin/learning-control", (HttpContext context, IAntiforgery csrf) =>
                ChangeLearning(context, csrf, openLearningStore)).RequireAuthorization();
        }
        if (openTransferLimits is not null)
        {
            app.MapGet(TransferLimitPath, (HttpContext context, IAntiforgery csrf) =>
                RenderTransferLimit(context, csrf, openTransferLimits)).RequireAuthorization();
            app.MapPost(TransferLimitPath, (HttpContext context, IAntiforgery csrf) =>
                SaveTransferLimit(context, csrf, openTransferLimits)).RequireAuthorization();
        }
    }

    private static IResult Home(HttpContext context, IAntiforgery csrf, ServerSetup setup,
        Action<string, Guid> validateInstalledState, bool hasLearning, bool hasTransferLimits)
    {
        var status = setup.Gate.GetStartupStatus(validateInstalledState);
        if (status.Mode == InstallationStartupMode.RecoveryRequired)
            return InstallationAdministration.RenderStartupStatus(context, status);
        var id = ReadIdentity(setup);
        if (id is null || !HasAccounts(setup, id.Value))
            return InstallationAdministration.RenderStartupStatus(context, status);

        string token = Token(context, csrf);
        if (context.User.Identity?.IsAuthenticated != true)
            return Page(context, "Вход администратора", $$"""
                <form method="post" action="/admin/login">
                  {{token}}
                  <p><label>Логин <input name="login" autocomplete="username" required></label></p>
                  <p><label>Пароль <input name="password" type="password" autocomplete="current-password" required></label></p>
                  <button type="submit">Войти</button>
                </form>
                """);

        if (context.User.Identity.Name is { } superLogin && setup.AdminDirectory(id.Value).IsSuper(superLogin))
        {
            string learningControlLink = hasLearning ? """ · <a href="/admin/learning-control">Режим обучения</a>""" : "";
            return Page(context, "Суперадминистратор", $$"""
                <p><a href="/admin/admins">Админы</a> · <a href="/admin/password">Сменить пароль</a>{{learningControlLink}}</p>
                <form method="post" action="/admin/logout">{{token}}<button type="submit">Выйти</button></form>
                """);
        }

        NodeSettings settings;
        try { settings = setup.Settings().Load(); }
        catch (FileNotFoundException) when (status.Mode == InstallationStartupMode.SetupInProgress)
        {
            return Page(context, "Настройки узла", $$"""
                <form method="post" action="/admin/settings">
                  {{token}}
                  <p><label>Имя узла <input name="name" required></label></p>
                  <p><label>Домен или IP с портом <input name="address" required></label></p>
                  <p><label>Часовой пояс журнала <input name="timeZone" placeholder="+3" required></label></p>
                  <button type="submit">Сохранить</button>
                </form>
                """);
        }

        string keysHtml;
        try
        {
            using var keys = setup.Keys().Load();
            keysHtml = $"""
                <p>Подпись <code>{Escape(keys.SigningFingerprint)}</code></p>
                <p>Шифрование <code>{Escape(keys.EncryptionFingerprint)}</code></p>
                <p><a href="/admin/keys/public">Открытые ключи для BlockPost_client</a></p>
                """;
            if (status.Mode == InstallationStartupMode.SetupInProgress)
                keysHtml += "<p>Защищённый обмен пока выключен. Настройте маршруты и доверие, затем продолжите через мастер <code>init</code> на хосте.</p>";
        }
        catch (FileNotFoundException) when (status.Mode == InstallationStartupMode.SetupInProgress)
        {
            keysHtml = $$"""
                <form method="post" action="/admin/keys">
                  {{token}}
                  <p><label><input name="confirm" value="yes" type="checkbox" required> Подтверждаю создание ключей этого узла</label></p>
                  <button type="submit">Создать ключи</button>
                </form>
                """;
        }

        string learningLink = hasLearning
            ? """<p><a href="/admin/learning">Режим обучения</a> · <a href="/admin/trust">Ручной допуск</a> · <a href="/admin/client-profiles">Профиль клиента</a> · <a href="/admin/blacklist">Блэклист</a></p>"""
            : "";
        string transferLimitLink = hasTransferLimits && status.Mode == InstallationStartupMode.Ready
            ? """<p><a href="/admin/transfer-limit">Передачи и очередь</a></p>"""
            : "";
        return Page(context, "Настройка BlockPost", $$"""
            <p>Узел <strong>{{Escape(settings.Name)}}</strong> · {{Escape(settings.Address)}}</p>
            {{keysHtml}}
            {{learningLink}}
            {{transferLimitLink}}
            <p><a href="/admin/journal">Журнал подключений</a></p>
            <p><a href="/admin/password">Сменить пароль</a></p>
            <form method="post" action="/admin/logout">{{token}}<button type="submit">Выйти</button></form>
            """);
    }

    private static IResult RenderTransferLimit(HttpContext context, IAntiforgery csrf,
        Func<TransferLimits?> openTransferLimits)
    {
        if (openTransferLimits() is not { } limits)
            return TransferLimitUnavailable(context);
        var (maximum, active, queueMaximum, queued) = limits.Read();
        int deferred = limits.ReadDeferredCount();
        return Page(context, "Передачи и очередь", $$"""
            <p>Входящие и исходящие передачи делят активные места.</p>
            <p>Активных передач: <strong>{{active}} из {{maximum}}</strong>.</p>
            <p>Исходящих передач в очереди: <strong>{{queued}} из {{queueMaximum}}</strong>.</p>
            <p>Ожидают повтора: <strong>{{deferred}}</strong>.</p>
            <p>При заполнении лимита новый локальный запрос получает HTTP 503. Пока запрос к занятому получателю ждёт повтора, его активное место может занять запрос к другому шлюзу.</p>
            <form method="post" action="{{TransferLimitPath}}">
              {{Token(context, csrf)}}
              <p><label>Всего передач одновременно
                <input name="maximum" type="number" min="{{TransferLimitStore.Minimum}}" max="{{TransferLimitStore.Maximum}}"
                  step="1" value="{{maximum.ToString(CultureInfo.InvariantCulture)}}" required></label></p>
              <p><label>Мест в очереди исходящих передач
                <input name="queueMaximum" type="number" min="{{TransferLimitStore.MinimumQueueMaximum}}"
                  max="{{TransferLimitStore.MaximumQueueMaximum}}" step="1"
                  value="{{queueMaximum.ToString(CultureInfo.InvariantCulture)}}" required></label></p>
              <button type="submit">Сохранить</button>
            </form>
            <p><a href="/admin">В админку</a></p>
            """);
    }

    private static async Task<IResult> SaveTransferLimit(HttpContext context, IAntiforgery csrf,
        Func<TransferLimits?> openTransferLimits)
    {
        if (!context.Request.HasFormContentType || !await csrf.IsRequestValidAsync(context))
            return Results.BadRequest();
        var form = await context.Request.ReadFormAsync(context.RequestAborted);
        if (form["maximum"].Count != 1 ||
            !int.TryParse(form["maximum"][0], NumberStyles.None, CultureInfo.InvariantCulture, out int maximum) ||
            maximum is < TransferLimitStore.Minimum or > TransferLimitStore.Maximum)
            return Results.BadRequest(
                $"Укажите целое число передач от {TransferLimitStore.Minimum} до {TransferLimitStore.Maximum}.");
        if (form["queueMaximum"].Count != 1 ||
            !int.TryParse(form["queueMaximum"][0], NumberStyles.None, CultureInfo.InvariantCulture, out int queueMaximum) ||
            queueMaximum is < TransferLimitStore.MinimumQueueMaximum or > TransferLimitStore.MaximumQueueMaximum)
            return Results.BadRequest(
                $"Укажите целое число мест в очереди от {TransferLimitStore.MinimumQueueMaximum} до {TransferLimitStore.MaximumQueueMaximum}.");
        if (openTransferLimits() is not { } limits)
            return TransferLimitUnavailable(context);
        try { limits.Save(maximum, queueMaximum); }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return TransferLimitUnavailable(context);
        }
        return Results.LocalRedirect(TransferLimitPath);
    }

    private static IResult TransferLimitUnavailable(HttpContext context) => Page(context, "Передачи и очередь",
        """<p>Не удалось открыть настройки передач. Проверьте состояние защищённого обмена и его базы.</p><p><a href="/admin">В админку</a></p>""",
        StatusCodes.Status503ServiceUnavailable);

    private static IResult Learning(HttpContext context, IAntiforgery csrf, Func<LearningStore?> openStore,
        int page, bool export = false)
    {
        if (page < 0)
            return Results.BadRequest("Некорректный номер страницы.");
        if (openStore() is not { } store)
            return LearningUnavailable(context);

        var nodes = store.ListCandidates(page);
        if (export)
        {
            context.Response.Headers.CacheControl = "no-store";
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            context.Response.Headers.ContentDisposition = "attachment; filename=blockpost-learned-keys.json";
            return Results.Json(nodes);
        }

        var status = store.ReadStatus();
        string deadline = status.ExpiresAtUtc is { } expires
            ? $"<p>Срок последнего окна — <time datetime=\"{Escape(expires.ToString("O", CultureInfo.InvariantCulture))}\">{Escape(FormatUtc(expires))}</time>.</p>"
            : "";
        string rows = string.Concat(nodes.Select(node => $"""
            <tr><td><code>{Escape(node.Fingerprint)}</code>
              <details><summary>Открытый ключ</summary><code>{Escape(node.SigningSpki)}</code></details></td>
            <td>{Escape(node.Role)}</td><td>{Escape(node.Name)}</td><td>{Escape(node.Address ?? "")}</td>
            <td>{Escape(node.ObservedIp ?? "")}</td><td>{Escape(node.Profile)}</td>
            <td>{Escape(string.Join(", ", node.Origins.Concat(node.TcpRoutes.Select(route => "TCP " + route))))}</td>
            <td>{Escape(FormatUtc(node.FirstSeenUtc))}</td><td>{Escape(FormatUtc(node.LastSeenUtc))}</td></tr>
            """));
        string previous = page > 0 ? $"""<a href="{LearningPath}?page={PageNumber(page - 1)}">Предыдущая страница</a>""" : "";
        string next = nodes.Length == LearningStore.CandidatePageSize && page < int.MaxValue
            ? $"""<a href="{LearningPath}?page={PageNumber(page + 1)}">Следующая страница</a>""" : "";
        string empty = nodes.Length == 0 ? "<p>На этой странице нет записей.</p>" : "";
        return Page(context, "Режим обучения", $$"""
            <p><a href="/admin">В админку</a> · <a href="/admin/trust">Доверенные ключи</a> · <a href="/admin/journal">Журнал подключений</a></p>
            <p><strong>{{(status.IsActive ? "Включён" : "Выключен")}}</strong></p>
            {{deadline}}
            <p>Знакомство запоминает ключ узла. Во время обучения маршрут добавляется после проверенного запроса к нему.
              Выученные маршруты сохраняются после выключения режима.</p>
            <p>Включать и выключать обучение может только суперадминистратор.</p>
            <h2>Узлы и выученные маршруты</h2>
            {{empty}}
            <table><thead><tr><th>Отпечаток</th><th>Роль</th><th>Имя</th><th>Заявленный адрес</th><th>Наблюдаемый IP</th>
              <th>Профиль</th><th>Маршруты</th><th>Первое знакомство</th><th>Последнее знакомство</th></tr></thead><tbody>{{rows}}</tbody></table>
            <p><a href="{{LearningPath}}/keys.json?page={{PageNumber(page)}}">Скачать открытые ключи с этой страницы</a></p>
            <p>{{previous}} {{next}}</p>
            """);
    }

    private static async Task<IResult> ChangeLearning(HttpContext context, IAntiforgery csrf,
        Func<LearningStore?> openStore)
    {
        if (!await csrf.IsRequestValidAsync(context))
            return Results.BadRequest();
        var form = await context.Request.ReadFormAsync(context.RequestAborted);
        if (form["action"].Count != 1 || form["action"][0] is not ("enable" or "disable"))
            return Results.BadRequest("Выберите включение или выключение режима обучения.");
        if (openStore() is not { } store)
            return LearningUnavailable(context);

        if (form["action"][0] == "enable")
        {
            if (form["durationMinutes"].Count != 1 ||
                !int.TryParse(form["durationMinutes"][0], NumberStyles.None, CultureInfo.InvariantCulture, out int minutes) ||
                minutes <= 0)
                return Results.BadRequest("Укажите положительный срок обучения в целых минутах.");
            store.Enable(TimeSpan.FromMinutes(minutes));
        }
        else
            store.Disable();
        return Results.LocalRedirect("/admin/learning-control");
    }

    private static IResult LearningControl(HttpContext context, IAntiforgery csrf, Func<LearningStore?> openStore)
    {
        if (openStore() is not { } store) return LearningUnavailable(context);
        var status = store.ReadStatus();
        string action = status.IsActive ? "disable" : "enable";
        string button = status.IsActive ? "Выключить сейчас" : "Включить";
        string duration = status.IsActive
            ? $"""<p>Окно открыто до {FormatUtc(status.ExpiresAtUtc!.Value)}.</p>"""
            : """<p><label>Срок обучения в минутах <input name="durationMinutes" type="number" min="1" step="1" required></label></p>""";
        return Page(context, "Режим обучения", $$"""
            <p><strong>{{(status.IsActive ? "Включён" : "Выключен")}}</strong></p>
            <p>Для подключения одного нового сервера используйте ручной допуск под обычной учётной записью.</p>
            <form method="post" action="/admin/learning-control">{{Token(context, csrf)}}
              {{duration}}
              <button type="submit" name="action" value="{{action}}">{{button}}</button></form>
            <p><a href="/admin">В админку</a></p>
            """);
    }

    private static IResult LearningUnavailable(HttpContext context) => Page(context, "Режим обучения",
        """<p>Обучение доступно после активации защищённого обмена.</p><p><a href="/admin">В админку</a></p>""",
        StatusCodes.Status503ServiceUnavailable);

    private static string FormatUtc(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

    private static string PageNumber(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static async Task<IResult> Login(HttpContext context, IAntiforgery csrf, ServerSetup setup)
    {
        if (!await csrf.IsRequestValidAsync(context))
            return Results.BadRequest();
        var form = await context.Request.ReadFormAsync(context.RequestAborted);
        if (form["login"].Count != 1 || form["password"].Count != 1 ||
            form["login"][0] is not { } login || form["password"][0] is not { } password)
            return Results.BadRequest();
        var id = ReadIdentity(setup);
        if (id is null || !HasAccounts(setup, id.Value) || !setup.Accounts(id.Value).TryVerify(login, password, out var stamp))
            return Page(context, "Вход отклонён", """<p>Проверьте логин и пароль. <a href="/admin">Вернуться ко входу</a>.</p>""",
                StatusCodes.Status401Unauthorized);
        try { setup.AdminDirectory(id.Value).EnsureMigrated(); }
        catch (InvalidDataException error)
        {
            return Page(context, "Нужно восстановление учётных записей", $"<p>{Escape(error.Message)}</p>", StatusCodes.Status409Conflict);
        }
        var identity = new ClaimsIdentity(
        [
            new(ClaimTypes.Name, login),
            new(InstallationClaim, id.Value.ToString("D")),
            new(StampClaim, stamp.ToString("D"))
        ], Scheme);
        await context.SignInAsync(Scheme, new ClaimsPrincipal(identity));
        return Results.LocalRedirect("/admin");
    }

    private static Guid? ReadIdentity(ServerSetup setup)
    {
        try { return setup.Gate.OpenExisting(setup.ValidateReadyState); }
        catch (InstallationStateException error) when (error.Code == InstallationFailure.SetupIncomplete)
        {
            try { return setup.Gate.GetConfiguringInstallationId(); }
            catch (InstallationStateException) { return null; }
        }
        catch (InstallationStateException) { return null; }
    }

    private static bool HasAccounts(ServerSetup setup, Guid id)
    {
        try { return setup.Accounts(id).HasValidAccounts(); }
        catch (Exception error) when (error is IOException or InvalidDataException or UnauthorizedAccessException or
            InvalidOperationException or System.Security.Cryptography.CryptographicException) { return false; }
    }

    private static bool CanConfigure(ServerSetup setup)
    {
        try { setup.Gate.GetConfiguringInstallationId(); return true; }
        catch (InstallationStateException) { return false; }
    }

    private static IResult Journal(HttpContext context, ServerSetup setup, DateOnly? date, string? ip, string? peer,
        string? key, DateTimeOffset? fromUtc, DateTimeOffset? beforeUtc, string? outcome, long offset)
    {
        ConnectionOutcome? outcomeFilter = null;
        if (!string.IsNullOrEmpty(outcome))
        {
            if (!Enum.TryParse(outcome, ignoreCase: true, out ConnectionOutcome parsed) || !Enum.IsDefined(parsed))
                return Results.BadRequest("Некорректный результат подключения.");
            outcomeFilter = parsed;
        }
        IPAddress? observedIp = null;
        if (ip is { Length: > 0 } && !IPAddress.TryParse(ip, out observedIp))
            return Results.BadRequest("Некорректный IP.");
        NodeSettings settings;
        try { settings = setup.Settings().Load(); }
        catch (FileNotFoundException) { return Results.LocalRedirect("/admin"); }
        var zone = JournalTimeZone.Resolve(settings.JournalTimeZone);
        var localDate = date ?? DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, zone).DateTime);
        ConnectionJournalPage page;
        try
        {
            page = setup.OpenJournal(settings).ReadPage(localDate,
                new(observedIp, string.IsNullOrEmpty(peer) ? null : peer, string.IsNullOrEmpty(key) ? null : key,
                    fromUtc, beforeUtc, outcomeFilter), offset, DailyConnectionJournal.MaximumPageSize);
        }
        catch (ArgumentException) { return Results.BadRequest("Некорректный фильтр журнала."); }
        string rows = string.Join("", page.Entries.Select(entry => $"""
            <tr><td>{Escape(entry.OccurredAtUtc.ToString("O"))}</td><td>{Escape(entry.DirectIp ?? "")}</td>
            <td>{Escape(entry.ForwardedIp ?? "")}</td><td>{Escape(entry.Peer?.Name ?? "")}</td>
            <td>{Escape(entry.Peer?.Address ?? "")}</td><td>{Escape(entry.Peer?.Fingerprint ?? "")}</td>
            <td>{Escape(OutcomeLabel(entry.Outcome))} {Escape(entry.RejectionReason?.ToString() ?? "")}</td></tr>
            """));
        string outcomeOptions = string.Concat(Enum.GetValues<ConnectionOutcome>().Select(value =>
            $"""<option value="{value}"{(value == outcomeFilter ? " selected" : "")}>{OutcomeLabel(value)}</option>"""));
        string next = "";
        string dateText = localDate.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        if (page.NextOffset is { } nextOffset)
        {
            var fields = context.Request.Query.SelectMany(field => field.Value
                    .Where(value => value is not null).Select(value => KeyValuePair.Create(field.Key, value)))
                .Where(field => !string.Equals(field.Key, "offset", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(field.Key, "date", StringComparison.OrdinalIgnoreCase));
            var query = QueryString.Create(fields.Append(KeyValuePair.Create<string, string?>("date", dateText))
                .Append(KeyValuePair.Create<string, string?>("offset", nextOffset.ToString(System.Globalization.CultureInfo.InvariantCulture))));
            next = $"""<p><a href="{Escape("/admin/journal" + query)}">Следующая страница</a></p>""";
        }
        string warning = page.HasIncompleteTail ? "<p>Последняя запись в файле не завершена.</p>" : "";
        return Page(context, "Журнал подключений", $$"""
            <p><a href="/admin">В админку</a></p>
            <form method="get" action="/admin/journal">
              <label>Дата файла <input name="date" type="date" value="{{dateText}}"></label>
              <label>IP <input name="ip" value="{{Escape(ip ?? "")}}"></label>
              <label>Имя или адрес <input name="peer" value="{{Escape(peer ?? "")}}"></label>
              <label>Отпечаток <input name="key" value="{{Escape(key ?? "")}}"></label>
              <label>Результат <select name="outcome"><option value="">Все</option>{{outcomeOptions}}</select></label>
              <button type="submit">Найти</button>
            </form>
            {{warning}}
            <table><thead><tr><th>UTC</th><th>IP соединения</th><th>IP за прокси</th><th>Узел</th><th>Адрес</th><th>Ключ</th><th>Результат</th></tr></thead>
              <tbody>{{rows}}</tbody></table>
            {{next}}
            """);
    }

    private static string OutcomeLabel(ConnectionOutcome outcome) => outcome switch
    {
        ConnectionOutcome.Allowed => "Разрешено",
        ConnectionOutcome.Rejected => "Отклонено",
        ConnectionOutcome.Blocked => "Заблокировано",
        _ => outcome.ToString()
    };

    internal static string Token(HttpContext context, IAntiforgery csrf)
    {
        var token = csrf.GetAndStoreTokens(context);
        return $"""<input type="hidden" name="{Escape(token.FormFieldName)}" value="{Escape(token.RequestToken ?? "")}">""";
    }

    internal static IResult Page(HttpContext context, string title, string content, int status = StatusCodes.Status200OK)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["X-Content-Type-Options"] = "nosniff";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";
        context.Response.Headers["Content-Security-Policy"] = "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
        return Results.Content($$"""
            <!doctype html><html lang="ru">
            <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
            <title>BlockPost · {{Escape(title)}}</title>
            <main><h1>{{Escape(title)}}</h1>{{content}}</main>
            <footer>BlockPost {{Escape(ServerSetup.Version)}}</footer></html>
            """, "text/html; charset=utf-8", statusCode: status);
    }

    private static string Escape(string value) => HtmlEncoder.Default.Encode(value);
}
