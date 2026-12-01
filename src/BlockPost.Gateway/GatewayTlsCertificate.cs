using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal static class GatewayTlsCertificate
{
    public static X509Certificate2 PrepareForTls(X509Certificate2 certificate)
    {
        if (!OperatingSystem.IsWindows())
            return certificate;

        // Schannel needs a native key container for certificates created from PEM.
        // The temporary machine key is deleted when the imported certificate is disposed.
        using (certificate)
        {
            byte[] pkcs12 = certificate.Export(X509ContentType.Pkcs12);
            try { return X509CertificateLoader.LoadPkcs12(pkcs12, null, X509KeyStorageFlags.MachineKeySet); }
            finally { CryptographicOperations.ZeroMemory(pkcs12); }
        }
    }
}
