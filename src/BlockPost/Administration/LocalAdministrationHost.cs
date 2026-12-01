using System.Globalization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;

namespace BlockPost.Administration;

/// <summary>Создаёт административное приложение, доступное только через Unix-сокет.</summary>
public static class LocalAdministrationHost
{
    public static WebApplicationBuilder CreateBuilder(string socketPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(socketPath);
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Административному хосту нужен Unix-сокет.");
        if (!Path.IsPathFullyQualified(socketPath))
            throw new ArgumentException("Укажите абсолютный путь административного сокета.", nameof(socketPath));
        socketPath = Path.GetFullPath(socketPath);
        var directory = Directory.GetParent(socketPath) ??
            throw new ArgumentException("Административному сокету нужен отдельный каталог.", nameof(socketPath));
        for (var current = directory; current is not null; current = current.Parent)
        {
            if ((current.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                throw new InvalidOperationException("Каталог административного сокета должен быть физическим.");
        }
        const UnixFileMode publicAccess = UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if ((File.GetUnixFileMode(directory.FullName) & publicAccess) != 0)
            throw new InvalidOperationException("Каталог административного сокета должен быть закрыт для прочих пользователей.");

        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            EnvironmentName = Microsoft.Extensions.Hosting.Environments.Production,
        });
        // Адреса хоста из окружения не должны вытеснить заданный ниже Unix-сокет.
        builder.WebHost.PreferHostingUrls(false);
        builder.WebHost.ConfigureKestrel(options =>
        {
            // Отдельный административный хост не принимает адреса слушателей из
            // appsettings или окружения. Публичный обмен настраивается отдельно.
            options.Configure(new ConfigurationBuilder().Build(), reloadOnChange: false);
            options.AddServerHeader = false;
            options.ListenUnixSocket(socketPath, listener => listener.Protocols = HttpProtocols.Http1);
        });
        return builder;
    }

    public static void RequireLocalBrowser(WebApplication app, int browserPort)
    {
        ArgumentNullException.ThrowIfNull(app);
        if (browserPort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(browserPort));
        string authority = "127.0.0.1:" + browserPort.ToString(CultureInfo.InvariantCulture);
        app.Use(async (context, next) =>
        {
            // nginx передаёт Host исходного запроса. Это исключает DNS rebinding,
            // при котором стороннее имя начинает указывать на loopback VM.
            var host = context.Request.Host.Value;
            if (!string.Equals(host, authority, StringComparison.Ordinal) &&
                !(browserPort == 80 && string.Equals(host, "127.0.0.1", StringComparison.Ordinal)))
            {
                context.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }
            await next(context);
        });
    }
}
