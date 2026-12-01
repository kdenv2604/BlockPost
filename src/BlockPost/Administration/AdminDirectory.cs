using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace BlockPost.Administration;

/// <summary>Метаданные администраторов, защищённые ключом конкретной установки.</summary>
public sealed class AdminDirectory(string directory, string keyPath, Guid installationId)
{
    private const string FileName = "administrators.index";
    private readonly AdminCredentialStore credentials = new(directory, keyPath, installationId);
    private sealed record Entry(string Digest, string? Login, bool Super);
    private sealed record Index(List<Entry> Entries)
    {
        public string? PendingOperation { get; set; }
        public string? PendingDigest { get; set; }
    }
    private string IndexPath => Path.Combine(directory, FileName);

    public void EnsureMigrated() => WithLock(_ => true);

    public bool IsSuper(string login) => WithLock(index =>
        index.Entries.Any(e => e.Digest == Digest(login) && e.Super));

    public IReadOnlyList<string> List(string actor) => WithLock(index =>
    {
        RequireSuper(index, actor);
        return index.Entries.Select(e => e.Login ?? actor).ToArray();
    });

    public void Create(string actor, string login, string password) => WithLock(index =>
    {
        RequireSuper(index, actor);
        var entry = new Entry(Digest(login), login, false);
        if (index.Entries.Any(e => e.Digest == entry.Digest))
            throw new InvalidOperationException("Администратор уже существует.");
        // Промежуточное намерение позволяет после сбоя завершить или откатить создание.
        index.Entries.Add(entry);
        index.PendingOperation = "create";
        index.PendingDigest = entry.Digest;
        Save(index);
        credentials.Create(login, password);
        index.PendingOperation = index.PendingDigest = null;
        Save(index);
        return true;
    });

    public void Delete(string actor, string login) => WithLock(index =>
    {
        RequireSuper(index, actor);
        var entry = index.Entries.SingleOrDefault(e => e.Digest == Digest(login))
            ?? throw new InvalidOperationException("Администратор не найден.");
        if (entry.Super)
            throw new InvalidOperationException("Нельзя удалить суперадминистратора.");
        index.PendingOperation = "delete";
        index.PendingDigest = entry.Digest;
        Save(index);
        credentials.Delete(login);
        index.Entries.Remove(entry);
        index.PendingOperation = index.PendingDigest = null;
        Save(index);
        return true;
    });

    public void ResetPassword(string actor, string login, string password) => WithLock(index =>
    {
        RequireSuper(index, actor);
        if (!index.Entries.Any(e => e.Digest == Digest(login) && !e.Super))
            throw new InvalidOperationException("Обычный администратор не найден.");
        credentials.ResetPassword(login, password);
        return true;
    });

    public bool ChangeOwnPassword(string login, string oldPassword, string newPassword) => WithLock(index =>
    {
        if (!index.Entries.Any(e => e.Digest == Digest(login)) ||
            !credentials.TryVerify(login, oldPassword, out _))
            return false;
        credentials.ResetPassword(login, newPassword);
        return true;
    });

    private T WithLock<T>(Func<Index, T> action)
    {
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var fileLock = new FileStream(Path.Combine(directory, ".admins.lock"), options);
        return action(LoadOrMigrate());
    }

    private Index LoadOrMigrate()
    {
        if (!credentials.HasValidAccounts()) throw new InvalidDataException("Учётные записи отсутствуют.");
        var files = Directory.EnumerateFiles(directory, "*.bpa").Select(Path.GetFileNameWithoutExtension).ToHashSet(StringComparer.Ordinal);
        Index index;
        if (!File.Exists(IndexPath))
        {
            // В старом формате нет порядка создания. Единственную запись можно выбрать без угадывания.
            if (files.Count != 1) throw new InvalidDataException("Нельзя определить первого администратора: найдено несколько записей.");
            index = new Index([new Entry(files.Single()!, null, true)]);
            Save(index);
        }
        else
        {
            var info = new FileInfo(IndexPath);
            if ((info.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0 ||
                !OperatingSystem.IsWindows() && File.GetUnixFileMode(IndexPath) is not
                    (UnixFileMode.UserRead | UnixFileMode.UserWrite) and not UnixFileMode.UserRead)
                throw new InvalidDataException("Список администраторов должен быть закрытым обычным файлом.");
            byte[] record = File.ReadAllBytes(IndexPath);
            if (record.Length < 30 || record[0] != 1) throw new InvalidDataException("Некорректный список администраторов.");
            byte[] key = File.ReadAllBytes(keyPath);
            byte[] plain = new byte[record.Length - 29];
            try
            {
                using var cipher = new AesGcm(key, 16);
                cipher.Decrypt(record.AsSpan(1, 12), record.AsSpan(29), record.AsSpan(13, 16), plain, installationId.ToByteArray());
                index = JsonSerializer.Deserialize<Index>(plain) ?? throw new InvalidDataException("Некорректный список администраторов.");
            }
            finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(plain); }
        }
        if (index.PendingOperation is not null || index.PendingDigest is not null)
        {
            var pending = index.Entries.SingleOrDefault(e => e.Digest == index.PendingDigest);
            if (pending is null || pending.Super || pending.Login is null || Digest(pending.Login) != pending.Digest)
                throw new InvalidDataException("Некорректная незавершённая операция с администратором.");
            if (index.PendingOperation == "delete")
            {
                if (files.Contains(pending.Digest)) credentials.Delete(pending.Login);
                files.Remove(pending.Digest);
                index.Entries.Remove(pending);
            }
            else if (index.PendingOperation == "create")
            {
                if (!files.Contains(pending.Digest)) index.Entries.Remove(pending);
            }
            else throw new InvalidDataException("Неизвестная операция с администратором.");
            index.PendingOperation = index.PendingDigest = null;
            Save(index);
        }
        if (index.Entries.Count(e => e.Super) != 1 || index.Entries.Count != files.Count ||
            index.Entries.Any(e => e.Login is not null && Digest(e.Login) != e.Digest || !e.Super && e.Login is null) ||
            index.Entries.Any(e => !files.Contains(e.Digest)) || index.Entries.Select(e => e.Digest).Distinct().Count() != files.Count)
            throw new InvalidDataException("Записи и список администраторов не совпадают; требуется восстановление.");
        return index;
    }

    private void Save(Index index)
    {
        byte[] key = File.ReadAllBytes(keyPath);
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(index);
        byte[] record = new byte[29 + plain.Length];
        string temporary = IndexPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            record[0] = 1;
            RandomNumberGenerator.Fill(record.AsSpan(1, 12));
            using (var cipher = new AesGcm(key, 16))
                cipher.Encrypt(record.AsSpan(1, 12), plain, record.AsSpan(29), record.AsSpan(13, 16), installationId.ToByteArray());
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var stream = new FileStream(temporary, options)) { stream.Write(record); stream.Flush(true); }
            File.Move(temporary, IndexPath, true);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    private static string Digest(string login) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(login)));
    private static void RequireSuper(Index index, string actor)
    {
        if (!index.Entries.Any(e => e.Super && e.Digest == Digest(actor))) throw new UnauthorizedAccessException();
    }
}
