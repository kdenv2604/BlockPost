using BlockPost.Administration;
using Microsoft.AspNetCore.Server.Kestrel.Core;

internal sealed class GatewayLocalHttp(string settingsSocket) : IDisposable
{
    public string SocketPath { get; } = GatewayDirectService.CreateBridgePath(settingsSocket);

    public WebApplicationBuilder CreateBuilder()
    {
        if (!OperatingSystem.IsWindows())
            return LocalAdministrationHost.CreateBuilder(SocketPath);

        // TLS внешнего входа выполняется в Go. Локальный HTTP доступен только в каталоге
        // с ACL учётной записи службы, где помощник подключается по Unix-сокету.
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.WebHost.PreferHostingUrls(false);
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Configure(new ConfigurationBuilder().Build(), reloadOnChange: false);
            options.AddServerHeader = false;
            options.ListenUnixSocket(SocketPath, listener => listener.Protocols = HttpProtocols.Http1);
        });
        return builder;
    }

    public void Dispose() => GatewayDirectService.DeleteBridgePath(SocketPath);
}
