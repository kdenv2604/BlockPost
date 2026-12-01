using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;

internal static partial class AdminPages
{
    private static void MapAdmins(WebApplication app, ServerSetup setup)
    {
        app.MapGet("/admin/admins", (HttpContext context, IAntiforgery csrf) =>
        {
            var id = ReadIdentity(setup);
            string? actor = context.User.Identity?.Name;
            if (id is null || actor is null) return Results.Unauthorized();
            try
            {
                var directory = setup.AdminDirectory(id.Value);
                if (!directory.IsSuper(actor)) return Results.StatusCode(403);
                string token = Token(context, csrf);
                string rows = string.Join("", directory.List(actor).Where(name => name != actor).Select(name => $$"""
                    <li><strong>{{Escape(name)}}</strong>
                      <form method="post" action="/admin/admins/reset">{{token}}<input type="hidden" name="login" value="{{Escape(name)}}">
                        <input type="password" name="password" autocomplete="new-password" required><button>Сменить пароль</button></form>
                      <form method="post" action="/admin/admins/delete">{{token}}<input type="hidden" name="login" value="{{Escape(name)}}">
                        <button>Удалить</button></form></li>
                    """));
                return Page(context, "Админы", $$"""
                    <p>Суперадминистратор: {{Escape(actor)}}</p><ul>{{rows}}</ul>
                    <h2>Добавить администратора</h2><form method="post" action="/admin/admins/create">{{token}}
                      <label>Логин <input name="login" required></label>
                      <label>Пароль <input name="password" type="password" autocomplete="new-password" required></label>
                      <button>Создать</button></form><p><a href="/admin">В админку</a></p>
                    """);
            }
            catch (InvalidDataException error) { return Page(context, "Ошибка администраторов", $"<p>{Escape(error.Message)}</p>", 409); }
        }).RequireAuthorization();

        foreach (string operation in new[] { "create", "delete", "reset" })
            app.MapPost("/admin/admins/" + operation, async (HttpContext context, IAntiforgery csrf) =>
            {
                if (!await csrf.IsRequestValidAsync(context)) return Results.BadRequest();
                var id = ReadIdentity(setup);
                string? actor = context.User.Identity?.Name;
                if (id is null || actor is null) return Results.Unauthorized();
                var form = await context.Request.ReadFormAsync(context.RequestAborted);
                if (form["login"].Count != 1 || operation != "delete" && form["password"].Count != 1) return Results.BadRequest();
                try
                {
                    var directory = setup.AdminDirectory(id.Value);
                    string login = form["login"].ToString();
                    if (operation == "create") directory.Create(actor, login, form["password"].ToString());
                    else if (operation == "delete") directory.Delete(actor, login);
                    else directory.ResetPassword(actor, login, form["password"].ToString());
                    return Results.LocalRedirect("/admin/admins");
                }
                catch (UnauthorizedAccessException) { return Results.StatusCode(403); }
                catch (Exception error) when (error is InvalidOperationException or InvalidDataException or ArgumentException or IOException)
                { return Page(context, "Ошибка администраторов", $"<p>{Escape(error.Message)}</p>", 400); }
            }).RequireAuthorization();

        app.MapGet("/admin/password", (HttpContext context, IAntiforgery csrf) => Page(context, "Сменить пароль", $$"""
            <form method="post" action="/admin/password">{{Token(context, csrf)}}
              <p><label>Текущий пароль <input name="current" type="password" autocomplete="current-password" required></label></p>
              <p><label>Новый пароль <input name="password" type="password" autocomplete="new-password" required></label></p>
              <p><label>Повторите пароль <input name="confirmation" type="password" autocomplete="new-password" required></label></p>
              <button>Сменить</button></form><p><a href="/admin">В админку</a></p>
            """)).RequireAuthorization();
        app.MapPost("/admin/password", async (HttpContext context, IAntiforgery csrf) =>
        {
            if (!await csrf.IsRequestValidAsync(context)) return Results.BadRequest();
            var id = ReadIdentity(setup);
            string? login = context.User.Identity?.Name;
            if (id is null || login is null) return Results.Unauthorized();
            var form = await context.Request.ReadFormAsync(context.RequestAborted);
            if (form["current"].Count != 1 || form["password"].Count != 1 || form["confirmation"].Count != 1 ||
                form["password"].ToString() != form["confirmation"].ToString()) return Results.BadRequest("Пароли не совпадают.");
            try
            {
                if (!setup.AdminDirectory(id.Value).ChangeOwnPassword(login, form["current"].ToString(), form["password"].ToString()))
                    return Results.BadRequest("Неверный текущий пароль.");
                await context.SignOutAsync(Scheme);
                return Results.LocalRedirect("/admin");
            }
            catch (Exception error) when (error is InvalidOperationException or InvalidDataException or ArgumentException or IOException)
            { return Page(context, "Ошибка смены пароля", $"<p>{Escape(error.Message)}</p>", 400); }
        }).RequireAuthorization().RequireRateLimiting("admin-login");
    }
}
