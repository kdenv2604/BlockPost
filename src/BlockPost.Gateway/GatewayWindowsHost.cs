using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;

internal sealed record GatewayWindowsSettings(string WssAddress, string? LearningAddress,
    string CertificateFile, string PrivateKeyFile, string? LearningCaFile)
{
    public static GatewayWindowsSettings Load(string path)
    {
        var settings = LocalRelaySettings.LoadConfig<GatewayWindowsSettings>(path, "BLOCKPOST_WINDOWS_CONFIG");
        var wss = GatewayDirectSettings.ParseEndpoint(settings.WssAddress);
        var learning = GatewayDirectSettings.ParseEndpoint(settings.LearningAddress);
        if (wss is null || wss.Equals(learning) || (learning is null) != (settings.LearningCaFile is null))
            throw new InvalidDataException("Windows needs a WSS listener and a separate address and CA file for optional enrollment.");

        RequireRegularFile(settings.CertificateFile);
        RequireRegularFile(settings.PrivateKeyFile);
        if (settings.LearningCaFile is { } caFile)
            RequireRegularFile(caFile);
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
    private readonly GatewayWindowsSettings _settings;
    private readonly X509Certificate2 _leaf;
    private readonly X509Certificate2Collection _chain = [];
    private readonly X509Certificate2Collection _learningAuthorities = [];

    public GatewayWindowsHost(GatewayWindowsSettings settings)
    {
        _settings = settings;
        _leaf = GatewayTlsCertificate.PrepareForTls(X509Certificate2.CreateFromPemFile(settings.CertificateFile, settings.PrivateKeyFile));
        try
        {
            _chain.ImportFromPemFile(settings.CertificateFile);
            foreach (var duplicate in _chain.Cast<X509Certificate2>().Where(certificate => certificate.Equals(_leaf)).ToArray())
            {
                _chain.Remove(duplicate);
                duplicate.Dispose();
            }
            if (settings.LearningCaFile is { } authoritiesFile)
            {
                _learningAuthorities.ImportFromPemFile(authoritiesFile);
                if (_learningAuthorities.Count == 0 || _learningAuthorities.Cast<X509Certificate2>().Any(authority =>
                        !authority.Extensions.OfType<X509BasicConstraintsExtension>().Any(extension => extension.CertificateAuthority)))
                    throw new InvalidDataException("The learning CA file must contain only CA certificates.");
            }
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public WebApplicationBuilder CreateExchangeBuilder() =>
        CreateBuilder(GatewayDirectSettings.ParseEndpoint(_settings.WssAddress)!, requirePartnerCertificate: false);

    public WebApplicationBuilder CreateLearningBuilder() =>
        CreateBuilder(GatewayDirectSettings.ParseEndpoint(_settings.LearningAddress)!, requirePartnerCertificate: true);

    public void Dispose()
    {
        _leaf.Dispose();
        foreach (var certificate in _chain.Cast<X509Certificate2>().Concat(_learningAuthorities.Cast<X509Certificate2>()))
            certificate.Dispose();
    }

    private WebApplicationBuilder CreateBuilder(IPEndPoint endpoint, bool requirePartnerCertificate)
    {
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
                    if (requirePartnerCertificate)
                    {
                        https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                        https.ClientCertificateValidation = (certificate, offered, _) => VerifyPartnerCertificate(certificate, offered);
                    }
                });
            });
        });
        return builder;
    }

    private bool VerifyPartnerCertificate(X509Certificate2 certificate, X509Chain? offered)
    {
        using var chain = new X509Chain();
        var policy = chain.ChainPolicy;
        // This HTTPS listener accepts only the configured partner trust anchors. Certificates
        // from the machine's public trust store cannot enroll new gateways.
        policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        policy.CustomTrustStore.AddRange(_learningAuthorities);
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
        policy.RevocationMode = X509RevocationMode.NoCheck;
        policy.DisableCertificateDownloads = true;
        if (offered is not null)
            for (int index = 1; index < offered.ChainElements.Count; index++)
                policy.ExtraStore.Add(offered.ChainElements[index].Certificate);
        return chain.Build(certificate);
    }
}
