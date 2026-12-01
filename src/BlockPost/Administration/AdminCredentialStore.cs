using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace BlockPost.Administration;

/// <summary>Хранит зашифрованные записи проверки паролей администраторов одной установки.</summary>
/// <remarks>Вызывающий код проверяет полномочия на создание и сброс, ограничивает частоту входа
/// и сверяет штамп учётной записи с сеансом. На Windows ограничение ACL обеспечивает оператор.</remarks>
public sealed class AdminCredentialStore
{
    private const byte Version = 1;
    private const int Iterations = 600_000;
    private const int KeySize = 32;
    private const int SaltSize = 16;
    private const int HashSize = 32;
    private const int StampSize = 16;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int PlaintextSize = SaltSize + HashSize + StampSize;
    private const int NonceOffset = 1;
    private const int TagOffset = NonceOffset + NonceSize;
    private const int CiphertextOffset = TagOffset + TagSize;
    private const int RecordSize = CiphertextOffset + PlaintextSize;
    private const int MaxLoginLength = 256;
    private const int MaxPasswordLength = 1024;
    private const string RecordSuffix = ".bpa";
    private const UnixFileMode OwnerFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode OwnerDirectory = OwnerFile | UnixFileMode.UserExecute;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private readonly string _directory;
    private readonly string _keyPath;
    private readonly Guid _installationId;

    public AdminCredentialStore(string directory, string encryptionKeyPath, Guid installationId)
    {
        if (installationId == Guid.Empty)
            throw new ArgumentException("Нужен идентификатор установки.", nameof(installationId));

        _directory = NormalizeAbsolute(directory);
        _keyPath = NormalizeAbsolute(encryptionKeyPath);
        _installationId = installationId;
        var keyLocation = Path.GetRelativePath(_directory, _keyPath);
        if (!Path.IsPathRooted(keyLocation) && keyLocation != ".." &&
            !keyLocation.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new ArgumentException("Ключ должен находиться вне каталога учётных записей.", nameof(encryptionKeyPath));

        RequirePrivateDirectory(_directory);
        RequirePrivateDirectory(Path.GetDirectoryName(_keyPath)!);
    }

    /// <summary>Создаёт новый ключ. Существующий ключ сохраняется.</summary>
    public static void CreateEncryptionKey(string path)
    {
        path = NormalizeAbsolute(path);
        RequirePrivateDirectory(Path.GetDirectoryName(path)!);
        Span<byte> key = stackalloc byte[KeySize];
        try
        {
            RandomNumberGenerator.Fill(key);
            Publish(path, key, overwrite: false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public Guid Create(string login, ReadOnlySpan<char> password) => Save(login, password, replace: false);

    public Guid ResetPassword(string login, ReadOnlySpan<char> password) => Save(login, password, replace: true);

    public void Delete(string login)
    {
        var digest = DigestLogin(login);
        using var writeLock = new FileStream(Path.Combine(_directory, ".write-lock"), PrivateOptions(FileMode.OpenOrCreate));
        Span<byte> plaintext = stackalloc byte[PlaintextSize];
        try
        {
            if (!TryRead(digest, plaintext))
                throw new InvalidOperationException("Учётная запись администратора отсутствует.");
            File.Delete(RecordPath(digest));
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    public bool TryVerify(string login, ReadOnlySpan<char> password, out Guid securityStamp)
    {
        securityStamp = Guid.Empty;
        if (!IsLoginValid(login) || !IsPasswordValid(password))
            return false;

        var loginDigest = DigestLogin(login);
        Span<byte> record = stackalloc byte[PlaintextSize];
        Span<byte> candidate = stackalloc byte[HashSize];
        try
        {
            record.Clear();
            bool exists = TryRead(loginDigest, record);
            // Для неизвестного логина тоже выполняем KDF, чтобы отказ не был заметно быстрее.
            DerivePassword(password, record[..SaltSize], candidate);
            if (!CryptographicOperations.FixedTimeEquals(candidate, record.Slice(SaltSize, HashSize)) || !exists)
                return false;

            securityStamp = new Guid(record[(SaltSize + HashSize)..]);
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(record);
            CryptographicOperations.ZeroMemory(candidate);
        }
    }

    /// <summary>Возвращает текущий штамп для проверки существующей сессии.</summary>
    public Guid? GetSecurityStamp(string login)
    {
        Span<byte> record = stackalloc byte[PlaintextSize];
        try
        {
            return TryRead(DigestLogin(login), record) ? new Guid(record[(SaltSize + HashSize)..]) : null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(record);
        }
    }

    /// <summary>Проверяет, что есть хотя бы одна запись и все записи читаются с ключом этой установки.</summary>
    public bool HasValidAccounts()
    {
        Span<byte> record = stackalloc byte[PlaintextSize];
        Span<byte> loginDigest = stackalloc byte[HashSize];
        bool found = false;
        try
        {
            foreach (var path in Directory.EnumerateFileSystemEntries(_directory, "*" + RecordSuffix))
            {
                var name = Path.GetFileNameWithoutExtension(path);
                if (name.Length != 2 * HashSize ||
                    Convert.FromHexString(name, loginDigest, out _, out int decoded) != OperationStatus.Done ||
                    decoded != HashSize || !name.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F'))
                    throw new InvalidDataException("Некорректное имя записи администратора.");

                if (!TryRead(loginDigest, record))
                    throw new InvalidDataException("Запись администратора исчезла во время проверки.");
                found = true;
            }
            return found;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(record);
        }
    }

    private Guid Save(string login, ReadOnlySpan<char> password, bool replace)
    {
        var loginDigest = DigestLogin(login);
        if (!IsPasswordValid(password))
            throw new ArgumentException("Пароль имеет недопустимый размер или кодировку.", nameof(password));

        Span<byte> record = stackalloc byte[RecordSize];
        Span<byte> plaintext = stackalloc byte[PlaintextSize];
        Span<byte> key = stackalloc byte[KeySize];
        try
        {
            using var writeLock = new FileStream(Path.Combine(_directory, ".write-lock"), PrivateOptions(FileMode.OpenOrCreate));
            if (replace && !TryRead(loginDigest, plaintext))
                throw new InvalidOperationException("Учётная запись администратора отсутствует.");

            ReadPrivateFile(_keyPath, key);
            var salt = plaintext[..SaltSize];
            RandomNumberGenerator.Fill(salt);
            DerivePassword(password, salt, plaintext.Slice(SaltSize, HashSize));
            var stamp = Guid.NewGuid();
            stamp.TryWriteBytes(plaintext[(SaltSize + HashSize)..]);
            record[0] = Version;
            var nonce = record.Slice(NonceOffset, NonceSize);
            RandomNumberGenerator.Fill(nonce);
            using var cipher = new AesGcm(key, TagSize);
            cipher.Encrypt(nonce, plaintext, record[CiphertextOffset..], record.Slice(TagOffset, TagSize),
                AssociatedData(loginDigest));
            Publish(RecordPath(loginDigest), record, replace);
            return stamp;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private bool TryRead(ReadOnlySpan<byte> loginDigest, Span<byte> plaintext)
    {
        Span<byte> record = stackalloc byte[RecordSize];
        Span<byte> key = stackalloc byte[KeySize];
        try
        {
            try
            {
                ReadPrivateFile(RecordPath(loginDigest), record);
            }
            catch (FileNotFoundException)
            {
                return false;
            }

            if (record[0] != Version)
                throw new InvalidDataException("Версия записи администратора не поддерживается.");

            ReadPrivateFile(_keyPath, key);
            using var cipher = new AesGcm(key, TagSize);
            cipher.Decrypt(record.Slice(NonceOffset, NonceSize), record[CiphertextOffset..],
                record.Slice(TagOffset, TagSize), plaintext, AssociatedData(loginDigest));
            if (new Guid(plaintext[(SaltSize + HashSize)..]) == Guid.Empty)
                throw new InvalidDataException("Некорректный штамп учётной записи.");
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new InvalidDataException("Не удалось проверить подлинность записи администратора.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private byte[] AssociatedData(ReadOnlySpan<byte> loginDigest)
    {
        // Привязка к логину и установке не позволяет перенести файл в другую учётную запись.
        byte[] data = new byte[1 + StampSize + HashSize];
        data[0] = Version;
        _installationId.TryWriteBytes(data.AsSpan(1, StampSize));
        loginDigest.CopyTo(data.AsSpan(1 + StampSize));
        return data;
    }

    private string RecordPath(ReadOnlySpan<byte> loginDigest) =>
        Path.Combine(_directory, Convert.ToHexString(loginDigest) + RecordSuffix);

    private static byte[] DigestLogin(string login)
    {
        if (!IsLoginValid(login))
            throw new ArgumentException("Логин имеет недопустимый размер или содержит управляющие символы.", nameof(login));
        return SHA256.HashData(StrictUtf8.GetBytes(login));
    }

    private static bool IsLoginValid(string? login) =>
        login is { Length: > 0 and <= MaxLoginLength } && !string.IsNullOrWhiteSpace(login) &&
        !login.Any(char.IsControl) && IsValidUtf16(login);

    private static bool IsPasswordValid(ReadOnlySpan<char> password) =>
        password.Length is > 0 and <= MaxPasswordLength && IsValidUtf16(password);

    private static bool IsValidUtf16(ReadOnlySpan<char> value)
    {
        try
        {
            StrictUtf8.GetByteCount(value);
            return true;
        }
        catch (EncoderFallbackException)
        {
            return false;
        }
    }

    private static void DerivePassword(ReadOnlySpan<char> password, ReadOnlySpan<byte> salt, Span<byte> result) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, result, Iterations, HashAlgorithmName.SHA256);

    private static string NormalizeAbsolute(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!Path.IsPathFullyQualified(path))
            throw new ArgumentException("Нужен абсолютный путь.", nameof(path));
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }

    private static void RequirePrivateDirectory(string path)
    {
        for (DirectoryInfo? item = new(path); item is not null; item = item.Parent)
        {
            if ((File.GetAttributes(item.FullName) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) !=
                FileAttributes.Directory)
                throw new InvalidOperationException("Нужен существующий каталог без символьных ссылок.");
        }
        if (!OperatingSystem.IsWindows() && File.GetUnixFileMode(path) != OwnerDirectory)
            throw new InvalidOperationException("На Unix каталог учётных записей или ключа должен иметь права 0700.");
    }

    private static void ReadPrivateFile(string path, Span<byte> bytes)
    {
        var file = new FileInfo(path);
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        if ((File.GetAttributes(path) & excluded) != 0)
            throw new InvalidDataException("Нужен обычный файл без символьных ссылок.");
        if (!OperatingSystem.IsWindows() && File.GetUnixFileMode(path) is not (OwnerFile or UnixFileMode.UserRead))
            throw new InvalidDataException("На Unix файл должен иметь права 0600 или 0400.");
        if (file.Length != bytes.Length)
            throw new InvalidDataException("Некорректный размер защищённого файла.");

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (stream.Length != bytes.Length)
            throw new InvalidDataException("Некорректный размер защищённого файла.");
        stream.ReadExactly(bytes);
    }

    private static FileStreamOptions PrivateOptions(FileMode mode)
    {
        var options = new FileStreamOptions { Mode = mode, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = OwnerFile;
        return options;
    }

    private static void Publish(string path, ReadOnlySpan<byte> bytes, bool overwrite)
    {
        // Временный файл в том же каталоге позволяет заменить запись одним переименованием.
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        bool created = false;
        try
        {
            using (var stream = new FileStream(temporary, PrivateOptions(FileMode.CreateNew)))
            {
                created = true;
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temporary, path, overwrite);
            created = false;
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
