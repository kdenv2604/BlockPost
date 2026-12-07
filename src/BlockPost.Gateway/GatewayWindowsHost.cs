using System.Net;
using System.Text;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Core;

internal sealed record GatewayWindowsSettings(string WssAddress, string CertificateFile, string PrivateKeyFile,
    string? LearningAddress = null, string? LearningCaFile = null)
{
    public static GatewayWindowsSettings Load(string path)
    {
        var settings = LocalRelaySettings.LoadConfig<GatewayWindowsSettings>(path, "BLOCKPOST_WINDOWS_CONFIG");
        var wss = GatewayDirectSettings.ParseEndpoint(settings.WssAddress);
        if (wss is null)
            throw new InvalidDataException("Windows needs a WSS listener.");

        RequireRegularFile(settings.CertificateFile);
        RequireRegularFile(settings.PrivateKeyFile);
        return settings;
    }

    private static void RequireRegularFile(string path)
    {
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        if (!Path.IsPathFullyQualified(path) || (File.GetAttributes(path) & excluded) != 0)
            throw new InvalidDataException("Windows TLS certificates and keys must be regular files with absolute paths.");
    }
}

internal sealed class GatewayWindowsHost : IDisposable
{
    private const string ForbiddenPage = """
        <!doctype html><html lang="en"><meta charset="utf-8"><meta name="color-scheme" content="light dark"><title>403 Forbidden</title><style>html{color-scheme:light dark}body{text-align:center}@media(prefers-color-scheme:dark){html{background:#17191c;color:#f2f2f2}}</style><h1>BlockPost</h1><hr><h2>403 Forbidden</h2></html>
        """;
    private readonly GatewayWindowsSettings _settings;
    private readonly X509Certificate2 _leaf;
    private readonly X509Certificate2Collection _chain = [];

    public GatewayWindowsHost(GatewayWindowsSettings settings)
    {
        _settings = settings;
        _leaf = GatewayTlsCertificate.PrepareForTls(X509Certificate2.CreateFromPemFile(settings.CertificateFile, settings.PrivateKeyFile));
        try
        {
            GatewayTlsCertificate.RequireEcdsa(_leaf);
            _chain.ImportFromPemFile(settings.CertificateFile);
            foreach (var certificate in _chain)
                GatewayTlsCertificate.RequireEcdsa(certificate);
            foreach (var duplicate in _chain.Cast<X509Certificate2>().Where(certificate => certificate.Equals(_leaf)).ToArray())
            {
                _chain.Remove(duplicate);
                duplicate.Dispose();
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        _leaf.Dispose();
        foreach (var certificate in _chain)
            certificate.Dispose();
    }

    public WebApplicationBuilder CreateExchangeBuilder()
    {
        var endpoint = GatewayDirectSettings.ParseEndpoint(_settings.WssAddress)!;
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.WebHost.PreferHostingUrls(false);
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Configure(new ConfigurationBuilder().Build(), reloadOnChange: false);
            options.AddServerHeader = false;
            options.Listen(endpoint, port =>
            {
                port.Protocols = HttpProtocols.Http1;
                port.UseHttps(https =>
                {
                    https.SslProtocols = SslProtocols.Tls13;
                    https.ServerCertificate = _leaf;
                    https.ServerCertificateChain = _chain;
                    https.OnAuthenticate = (_, authentication) => authentication.AllowTlsResume = false;
                });
            });
        });
        return builder;
    }

    public static Task WriteForbiddenAsync(HttpContext context)
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        context.Response.ContentType = "text/html; charset=utf-8";
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.ContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; style-src 'sha256-D8bXthgdAsJv30tH/0azoOQYxKX9Ofl3S4+vlLdgu4g='";
        context.Response.Headers.XContentTypeOptions = "nosniff";
        return context.Response.WriteAsync(ForbiddenPage, Encoding.UTF8, context.RequestAborted);
    }

}
