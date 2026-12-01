using System.Buffers.Binary;
using System.Security.Cryptography;

namespace BlockPost.Security;

/// <summary>Открывает комплект закрытых ключей шлюза из внешнего хранилища.</summary>
/// <remarks>На Windows приватность каталога обеспечивает его ACL. Unix-права проверяются при открытии.</remarks>
public sealed class ServerExchangeKeyStore : IExchangeKeyStore
{
    private const int RsaBits = 3072;
    private const string P256Oid = "1.2.840.10045.3.1.7";
    private const int MaxBundleSize = 4096;
    private const int HeaderSize = 7;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;
    private static ReadOnlySpan<byte> Magic => "BPXK\u0001"u8;

    private readonly string _bundlePath;
    private readonly string _directory;

    public ServerExchangeKeyStore(string absoluteBundlePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(absoluteBundlePath);
        if (!Path.IsPathFullyQualified(absoluteBundlePath) || Path.EndsInDirectorySeparator(absoluteBundlePath))
            throw new ArgumentException("Укажите абсолютный путь к файлу комплекта ключей.", nameof(absoluteBundlePath));

        _bundlePath = Path.GetFullPath(absoluteBundlePath);
        _directory = Path.GetDirectoryName(_bundlePath) ??
            throw new ArgumentException("Файл комплекта должен находиться в отдельном каталоге.", nameof(absoluteBundlePath));
        var relative = Path.GetRelativePath(AppContext.BaseDirectory, _bundlePath);
        if (!Path.IsPathRooted(relative) && !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new ArgumentException("Каталог ключей должен находиться вне каталога приложения.", nameof(absoluteBundlePath));
    }

    /// <summary>Загружает уже опубликованный комплект. Состояние на диске не меняется.</summary>
    public ServerExchangeKeys Load()
    {
        RequirePrivateDirectory();
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        if ((File.GetAttributes(_bundlePath) & excluded) != 0)
            throw new InvalidDataException("Комплект ключей должен быть обычным файлом.");
        if (!OperatingSystem.IsWindows() && File.GetUnixFileMode(_bundlePath) is not (PrivateFile or UnixFileMode.UserRead))
            throw new InvalidDataException("Файл ключей на Unix должен иметь права 0600 или 0400.");

        long size = new FileInfo(_bundlePath).Length;
        if (size <= HeaderSize || size > MaxBundleSize)
            throw new InvalidDataException("Некорректный размер комплекта ключей.");

        Span<byte> bundle = stackalloc byte[(int)size];
        try
        {
            using var input = new FileStream(_bundlePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 0);
            input.ReadExactly(bundle);
            if (input.ReadByte() != -1)
                throw new InvalidDataException("Неизвестный формат комплекта ключей.");

            return ReadBundle(bundle);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bundle);
        }
    }

    /// <summary>Создаёт ключи после подтверждения оператором или возвращает существующий комплект.</summary>
    public ServerExchangeKeys CreateOrLoad()
    {
        try { return Load(); }
        catch (FileNotFoundException)
        {
            if (File.Exists(_bundlePath))
                return Load();
        }

        GenerateBundle(PublishIfMissing);
        return Load();
    }

    internal static ServerExchangeKeys ReadBundle(ReadOnlySpan<byte> bundle)
    {
        if (bundle.Length is <= HeaderSize or > MaxBundleSize || !bundle[..Magic.Length].SequenceEqual(Magic))
            throw new InvalidDataException("Неизвестный формат комплекта ключей.");

        int signingSize = BinaryPrimitives.ReadUInt16BigEndian(bundle[Magic.Length..HeaderSize]);
        if (signingSize == 0 || signingSize >= bundle.Length - HeaderSize)
            throw new InvalidDataException("Некорректные границы ключей в комплекте.");

        return Import(bundle.Slice(HeaderSize, signingSize), bundle[(HeaderSize + signingSize)..]);
    }

    internal static void GenerateBundle(Action<ReadOnlySpan<byte>> publish)
    {
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var decryption = RSA.Create(RsaBits);
        Span<byte> bundle = stackalloc byte[MaxBundleSize];
        try
        {
            if (!signing.TryExportPkcs8PrivateKey(bundle[HeaderSize..], out int signingSize) ||
                !decryption.TryExportPkcs8PrivateKey(bundle[(HeaderSize + signingSize)..], out int rsaSize))
                throw new CryptographicException("Размер сгенерированных ключей превышает предел комплекта.");

            Magic.CopyTo(bundle);
            BinaryPrimitives.WriteUInt16BigEndian(bundle[Magic.Length..HeaderSize], checked((ushort)signingSize));
            publish(bundle[..(HeaderSize + signingSize + rsaSize)]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bundle);
        }
    }

    private static ServerExchangeKeys Import(ReadOnlySpan<byte> signingPkcs8, ReadOnlySpan<byte> rsaPkcs8)
    {
        ECDsa? signing = null;
        RSA? decryption = null;
        try
        {
            signing = ECDsa.Create();
            signing.ImportPkcs8PrivateKey(signingPkcs8, out int signingRead);
            decryption = RSA.Create();
            decryption.ImportPkcs8PrivateKey(rsaPkcs8, out int rsaRead);
            if (signingRead != signingPkcs8.Length || rsaRead != rsaPkcs8.Length || decryption.KeySize != RsaBits ||
                signing.ExportParameters(includePrivateParameters: false).Curve.Oid.Value != P256Oid)
                throw new InvalidDataException("Комплект должен содержать закрытые ключи P-256 и RSA-3072.");

            var result = new ServerExchangeKeys(signing, decryption);
            signing = null;
            decryption = null;
            return result;
        }
        catch (CryptographicException)
        {
            throw new InvalidDataException("Не удалось загрузить закрытые ключи комплекта.");
        }
        finally
        {
            signing?.Dispose();
            decryption?.Dispose();
        }
    }

    private void RequirePrivateDirectory()
    {
        for (DirectoryInfo? directory = new(_directory); directory is not null; directory = directory.Parent)
        {
            if ((File.GetAttributes(directory.FullName) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) !=
                FileAttributes.Directory)
                throw new InvalidOperationException("Требуется физический каталог ключей без символьных ссылок.");
        }
        if (!OperatingSystem.IsWindows() && File.GetUnixFileMode(_directory) != PrivateDirectory)
            throw new InvalidOperationException("Каталог ключей на Unix должен иметь права 0700.");
    }

    private void PublishIfMissing(ReadOnlySpan<byte> bundle)
    {
        var temporary = _bundlePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = 0
        };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = PrivateFile;

        bool created = false;
        try
        {
            using (var output = new FileStream(temporary, options))
            {
                created = true;
                output.Write(bundle);
                output.Flush(flushToDisk: true);
            }

            // Публикуем оба ключа одним переименованием. Если другой вызов успел раньше,
            // общий путь сохраняется, а оба вызова возвращают опубликованный комплект.
            try
            {
                File.Move(temporary, _bundlePath, overwrite: false);
                created = false;
            }
            catch (IOException) when (File.Exists(_bundlePath)) { }
        }
        finally
        {
            if (created)
            {
                try { File.Delete(temporary); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }
}

/// <summary>Загруженные ключи одного шлюза. Освобождаются вместе с комплектом.</summary>
public sealed class ServerExchangeKeys : IDisposable
{
    internal ServerExchangeKeys(ECDsa signingKey, RSA decryptionKey)
    {
        SigningKey = signingKey;
        DecryptionKey = decryptionKey;
        SigningFingerprint = BlacklistKeys.FromVerifiedSpki(ExportSigningSpki());
        EncryptionFingerprint = BlacklistKeys.FromVerifiedSpki(ExportEncryptionSpki());
    }

    public ECDsa SigningKey { get; }
    public RSA DecryptionKey { get; }
    public string SigningFingerprint { get; }
    public string EncryptionFingerprint { get; }

    public byte[] ExportSigningSpki() => SigningKey.ExportSubjectPublicKeyInfo();
    public byte[] ExportEncryptionSpki() => DecryptionKey.ExportSubjectPublicKeyInfo();

    public void Dispose()
    {
        SigningKey.Dispose();
        DecryptionKey.Dispose();
    }
}
