using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal static class GatewayTlsCertificate
{
    public static void RequireEcdsa(X509Certificate2 certificate)
    {
        if (!IsEcdsa(certificate))
            throw new AuthenticationException("Сертификаты и подписи транспорта BlockPost должны использовать ECDSA.");
    }

    public static bool AcceptCarrier(string host, X509Certificate? remote, X509Chain? presentedChain, SslPolicyErrors errors)
    {
        if (remote is not X509Certificate2 certificate)
            return false;
        if (!IsEcdsa(certificate))
            return false;
        if (errors == SslPolicyErrors.None)
            return presentedChain is not null &&
                presentedChain.ChainElements.Cast<X509ChainElement>().All(element => IsEcdsa(element.Certificate));

        // Узлу с одним IP не нужен общий УЦ для внешнего соединения. Такой
        // сертификат годится только здесь, перед обязательной внутренней TLS-аутентификацией.
        if (!IPAddress.TryParse(host, out _) || errors != SslPolicyErrors.RemoteCertificateChainErrors ||
            !certificate.MatchesHostname(host, allowWildcards: false, allowCommonName: false) ||
            !certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData))
            return false;

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(certificate);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        return chain.Build(certificate) && chain.ChainElements.Count == 1;
    }

    private static bool IsEcdsa(X509Certificate2 certificate)
    {
        using var key = certificate.GetECDsaPublicKey();
        return key is not null && certificate.SignatureAlgorithm.Value is
            "1.2.840.10045.4.3.2" or "1.2.840.10045.4.3.3" or "1.2.840.10045.4.3.4";
    }

    public static X509Certificate2 PrepareForTls(X509Certificate2 certificate)
    {
        if (!OperatingSystem.IsWindows())
            return certificate;

        // Schannel нужен системный контейнер ключа. Пользовательский запуск
        // без прав записи в хранилище машины использует контейнер своей учётной записи.
        using (certificate)
        {
            string password = RandomNumberGenerator.GetHexString(64);
            byte[] pkcs12 = certificate.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);
            try
            {
                try { return X509CertificateLoader.LoadPkcs12(pkcs12, password, X509KeyStorageFlags.MachineKeySet); }
                catch (CryptographicException error) when (error.HResult == unchecked((int)0x80090010))
                {
                    return X509CertificateLoader.LoadPkcs12(pkcs12, password, X509KeyStorageFlags.UserKeySet);
                }
            }
            finally { CryptographicOperations.ZeroMemory(pkcs12); }
        }
    }
}
