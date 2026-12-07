internal sealed record GatewayWindowsSettings(string WssAddress, string CertificateFile, string PrivateKeyFile,
    string? LearningAddress = null, string? LearningCaFile = null)
{
    public static GatewayWindowsSettings Load(string path)
    {
        var settings = LocalRelaySettings.LoadConfig<GatewayWindowsSettings>(path, "BLOCKPOST_WINDOWS_CONFIG");
        if (GatewayDirectSettings.ParseEndpoint(settings.WssAddress) is null)
            throw new InvalidDataException("Для Windows требуется адрес WSS.");
        RequireRegularFile(settings.CertificateFile);
        RequireRegularFile(settings.PrivateKeyFile);
        return settings;
    }

    private static void RequireRegularFile(string path)
    {
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        if (!Path.IsPathFullyQualified(path) || (File.GetAttributes(path) & excluded) != 0)
            throw new InvalidDataException("Сертификат и ключ Windows должны быть обычными файлами по абсолютным путям.");
    }
}
