using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace BlockPost.Security;

public static class AeadSqliteVault
{
    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int MaximumSecretSize = 1024 * 1024;
    private const int FormatVersion = 1;
    private const UnixFileMode OwnerRead = UnixFileMode.UserRead;
    private const UnixFileMode OwnerWrite = OwnerRead | UnixFileMode.UserWrite;
    private const string Schema = """
        CREATE TABLE IF NOT EXISTS vault_secret (
            singleton INTEGER NOT NULL PRIMARY KEY CHECK (singleton = 1),
            version INTEGER NOT NULL CHECK (version = 1),
            nonce BLOB NOT NULL CHECK (typeof(nonce) = 'blob' AND length(nonce) = 12),
            tag BLOB NOT NULL CHECK (typeof(tag) = 'blob' AND length(tag) = 16),
            ciphertext BLOB NOT NULL CHECK (typeof(ciphertext) = 'blob')
        );
        """;

    private readonly record struct EncryptedSecret(byte[] Nonce, byte[] Tag, byte[] Ciphertext);

    // Вызывающий владеет возвращённым буфером и обязан очистить его после использования.
    public static byte[] Read(string databasePath, string sqliteLibraryPath, string keyFilePath, string scope)
    {
        (databasePath, sqliteLibraryPath, keyFilePath) = ResolvePaths(databasePath, sqliteLibraryPath, keyFilePath);
        var aad = AssociatedData(scope);
        try { _ = File.GetAttributes(databasePath); }
        catch (DirectoryNotFoundException error)
        {
            throw new FileNotFoundException("Файл сейфа отсутствует.", error);
        }
        using var database = new Sqlite(databasePath, sqliteLibraryPath, writable: false);
        var encrypted = ReadEncryptedSecret(database);
        var key = ReadKey(keyFilePath);
        try { return Decrypt(encrypted, key, aad); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static EncryptedSecret ReadEncryptedSecret(Sqlite database)
    {
        using (var table = database.Prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_secret';"))
            if (!table.Step()) throw new FileNotFoundException("В сейфе ещё нет записи.");

        using var statement = database.Prepare(
            "SELECT singleton, version, nonce, tag, ciphertext FROM vault_secret LIMIT 2;");
        if (!statement.Step()) throw new FileNotFoundException("В сейфе ещё нет записи.");
        if (statement.Integer(0) != 1 || statement.Integer(1) != FormatVersion)
            throw new CryptographicException("Формат или версия записи сейфа повреждены.");

        // Считываем только шифротекст. Проверяем единственность до выдачи открытых данных.
        var nonce = statement.Blob(2, NonceSize, NonceSize);
        var tag = statement.Blob(3, TagSize, TagSize);
        var ciphertext = statement.Blob(4, 1, MaximumSecretSize);
        if (statement.Step())
            throw new CryptographicException("В сейфе обнаружено несколько записей.");
        return new EncryptedSecret(nonce, tag, ciphertext);
    }

    private static byte[] Decrypt(EncryptedSecret encrypted, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad)
    {
        var plaintext = new byte[encrypted.Ciphertext.Length];
        try
        {
            using var cipher = new AesGcm(key, TagSize);
            cipher.Decrypt(encrypted.Nonce, encrypted.Ciphertext, encrypted.Tag, plaintext, aad);
            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private static EncryptedSecret Encrypt(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> key, ReadOnlySpan<byte> aad)
    {
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var tag = new byte[TagSize];
        var ciphertext = new byte[secret.Length];
        using var cipher = new AesGcm(key, TagSize);
        cipher.Encrypt(nonce, secret, ciphertext, tag, aad);
        return new EncryptedSecret(nonce, tag, ciphertext);
    }

    private static void BindEncryptedSecret(Statement statement, EncryptedSecret encrypted)
    {
        statement.Bind(1, encrypted.Nonce);
        statement.Bind(2, encrypted.Tag);
        statement.Bind(3, encrypted.Ciphertext);
    }

    private static void RequireSecretSize(ReadOnlySpan<byte> secret, string parameter)
    {
        if (secret.IsEmpty || secret.Length > MaximumSecretSize)
            throw new ArgumentOutOfRangeException(parameter, "Допускается секрет размером от 1 байта до 1 МиБ.");
    }

    public static void WriteNew(string databasePath, string sqliteLibraryPath, string keyFilePath, string scope,
        ReadOnlySpan<byte> secret)
    {
        RequireSecretSize(secret, nameof(secret));
        (databasePath, sqliteLibraryPath, keyFilePath) = ResolvePaths(databasePath, sqliteLibraryPath, keyFilePath);
        var aad = AssociatedData(scope);
        var key = ReadKey(keyFilePath);
        EncryptedSecret encrypted;
        try { encrypted = Encrypt(secret, key, aad); }
        finally { CryptographicOperations.ZeroMemory(key); }

        EnsureDatabaseFile(databasePath);
        using var database = new Sqlite(databasePath, sqliteLibraryPath, writable: true);
        database.Execute("BEGIN IMMEDIATE;");
        try
        {
            database.Execute(Schema);
            using (var statement = database.Prepare("""
                INSERT INTO vault_secret (singleton, version, nonce, tag, ciphertext)
                SELECT 1, 1, ?1, ?2, ?3
                WHERE NOT EXISTS (SELECT 1 FROM vault_secret);
                """))
            {
                BindEncryptedSecret(statement, encrypted);
                if (statement.Step() || database.Changes != 1)
                    throw new IOException("Сейф уже содержит запись.");
            }
            database.Execute("COMMIT;");
        }
        catch
        {
            // Сохраняем исходную ошибку. Закрытие соединения также откатывает незавершённую операцию.
            database.TryRollback();
            throw;
        }
    }

    // Сравнение и замена происходят под одной блокировкой SQLite. В ожидаемой
    // записи вызывающий код хранит уже проверенное поколение ключей.
    internal static bool TryReplace(string databasePath, string sqliteLibraryPath, string keyFilePath, string scope,
        ReadOnlySpan<byte> expectedRecord, ReadOnlySpan<byte> replacement)
    {
        RequireSecretSize(expectedRecord, nameof(expectedRecord));
        RequireSecretSize(replacement, nameof(replacement));
        (databasePath, sqliteLibraryPath, keyFilePath) = ResolvePaths(databasePath, sqliteLibraryPath, keyFilePath);
        var aad = AssociatedData(scope);
        using var database = new Sqlite(databasePath, sqliteLibraryPath, writable: true);
        database.Execute("PRAGMA synchronous = FULL;");
        database.Execute("BEGIN IMMEDIATE;");
        try
        {
            var previous = ReadEncryptedSecret(database);
            var key = ReadKey(keyFilePath);
            EncryptedSecret next;
            try
            {
                var plaintext = Decrypt(previous, key, aad);
                bool matches;
                try { matches = CryptographicOperations.FixedTimeEquals(plaintext, expectedRecord); }
                finally { CryptographicOperations.ZeroMemory(plaintext); }

                if (!matches)
                {
                    database.Execute("ROLLBACK;");
                    return false;
                }
                next = Encrypt(replacement, key, aad);
            }
            finally { CryptographicOperations.ZeroMemory(key); }

            using (var statement = database.Prepare("""
                UPDATE vault_secret SET nonce = ?1, tag = ?2, ciphertext = ?3
                WHERE singleton = 1 AND version = 1;
                """))
            {
                BindEncryptedSecret(statement, next);
                if (statement.Step() || database.Changes != 1)
                    throw new IOException("Запись сейфа для замены отсутствует.");
            }
            database.Execute("COMMIT;");
            return true;
        }
        catch
        {
            database.TryRollback();
            throw;
        }
    }

    private static (string Database, string Library, string Key) ResolvePaths(string database, string library, string key)
    {
        database = AbsolutePath(database);
        library = AbsolutePath(library);
        key = AbsolutePath(key);
        var pathComparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (database.Equals(key, pathComparison))
            throw new ArgumentException("Для файла сейфа и ключа требуются разные пути.");
        RejectLink(database);
        RejectLink(key);
        return (database, library, key);
    }

    private static string AbsolutePath(string path) =>
        Path.IsPathFullyQualified(path) ? Path.GetFullPath(path)
            : throw new ArgumentException("Для файла сейфа, ключа и библиотеки SQLite требуются абсолютные пути.");

    private static void RejectLink(string path)
    {
        var file = new FileInfo(path);
        if (file.LinkTarget is not null || (file.Exists && (file.Attributes & FileAttributes.ReparsePoint) != 0))
            throw new IOException("Для сейфа и ключа не допускаются ссылки.");
    }

    private static byte[] AssociatedData(string scope)
    {
        ArgumentException.ThrowIfNullOrEmpty(scope);
        if (scope.Length > 128)
            throw new ArgumentException("Слишком длинный идентификатор области сейфа.", nameof(scope));
        foreach (var character in scope)
            if (!char.IsAsciiLetterOrDigit(character) && character is not ('.' or '-' or '_' or ':' or '/'))
                throw new ArgumentException("Недопустимый идентификатор области сейфа.", nameof(scope));
        // The original domain separator is part of the persisted v1 format.
        return Encoding.ASCII.GetBytes("CGram.Security.AeadSqliteVault.v1\n" + scope);
    }

    private static byte[] ReadKey(string path)
    {
        using var file = OpenKey(path);
        // В Windows владелец развертывания защищает каталог файловым ACL. На Unix проверяем открытый дескриптор.
        if (!OperatingSystem.IsWindows() && !IsAllowedKeyMode(path, File.GetUnixFileMode(file)))
            throw new UnauthorizedAccessException("Ключ сейфа должен иметь права 0400 или 0600.");
        if (RandomAccess.GetLength(file) != KeySize)
            throw new CryptographicException("Ключ сейфа должен содержать 32 байта.");

        var key = new byte[KeySize];
        try
        {
            // Чтение по дескриптору не создаёт промежуточный буфер FileStream с копией ключа.
            for (var offset = 0; offset < key.Length;)
            {
                var count = RandomAccess.Read(file, key.AsSpan(offset), offset);
                if (count == 0) throw new CryptographicException("Длина ключа сейфа изменилась при чтении.");
                offset += count;
            }
            if (RandomAccess.GetLength(file) != KeySize)
                throw new CryptographicException("Длина ключа сейфа изменилась при чтении.");
            return key;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    private static bool IsAllowedKeyMode(string path, UnixFileMode mode)
    {
        if (mode is OwnerRead or OwnerWrite)
            return true;
        if (!OperatingSystem.IsLinux() || mode != (OwnerRead | UnixFileMode.GroupRead))
            return false;

        // systemd выдаёт расшифрованный ключ только из каталога учётных данных процесса.
        // Правило 0440 не действует для обычного файла ключа даже на Linux.
        string? configured = Environment.GetEnvironmentVariable("CREDENTIALS_DIRECTORY");
        if (string.IsNullOrWhiteSpace(configured) || !Path.IsPathFullyQualified(configured))
            return false;
        var directory = new DirectoryInfo(configured);
        return directory.LinkTarget is null &&
            string.Equals(path, Path.Combine(directory.FullName, "vault.key"), StringComparison.Ordinal);
    }

    private static SafeFileHandle OpenKey(string path)
    {
        try { return File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read); }
        catch (IOException error) when (error is FileNotFoundException or DirectoryNotFoundException)
        {
            // Наличие записи без ключа не должно запускать первичное заполнение сейфа.
            throw new CryptographicException("Файл ключа сейфа отсутствует.", error);
        }
    }

    private static void EnsureDatabaseFile(string path)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.ReadWrite,
            Share = FileShare.ReadWrite,
        };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = OwnerWrite;
        try { using var file = new FileStream(path, options); }
        catch (IOException) when (File.Exists(path)) { RejectLink(path); }
    }

    private sealed class Sqlite : IDisposable
    {
        private const int OpenReadOnly = 0x00000001;
        private const int OpenReadWrite = 0x00000002;
        private const int OpenFullMutex = 0x00010000;
        private const int OpenPrivateCache = 0x00040000;
        private const int OpenNoFollow = 0x01000000;
        private nint library;
        private nint connection;
        private readonly CloseFn close = null!;
        private readonly ExecuteFn execute;
        private readonly FreeFn free;
        private readonly PrepareFn prepare;
        private readonly ChangesFn changes;

        internal Sqlite(string path, string libraryPath, bool writable)
        {
            library = NativeLibrary.Load(libraryPath);
            try
            {
                var open = Import<OpenFn>("sqlite3_open_v2");
                close = Import<CloseFn>("sqlite3_close_v2");
                execute = Import<ExecuteFn>("sqlite3_exec");
                free = Import<FreeFn>("sqlite3_free");
                prepare = Import<PrepareFn>("sqlite3_prepare_v2");
                changes = Import<ChangesFn>("sqlite3_changes");
                var flags = (writable ? OpenReadWrite : OpenReadOnly) | OpenFullMutex | OpenPrivateCache | OpenNoFollow;
                using var filename = new NativeUtf8(path);
                Check(open(filename.Address, out connection, flags, 0), "open");
                Check(Import<TimeoutFn>("sqlite3_busy_timeout")(connection, 5000), "timeout");
                Execute("PRAGMA trusted_schema = OFF;");
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        internal int Changes => changes(connection);

        internal void Execute(string sql) => Check(ExecuteRaw(sql), "exec");

        internal void TryRollback() => _ = ExecuteRaw("ROLLBACK;");

        private int ExecuteRaw(string sql)
        {
            using var text = new NativeUtf8(sql);
            var result = execute(connection, text.Address, 0, 0, out var error);
            if (error != 0) free(error);
            return result;
        }

        internal Statement Prepare(string sql)
        {
            var finalize = Import<FinalizeFn>("sqlite3_finalize");
            using var text = new NativeUtf8(sql);
            var result = prepare(connection, text.Address, -1, out var statement, 0);
            if (result != 0 || statement == 0)
            {
                if (statement != 0) _ = finalize(statement);
                Check(result, "prepare");
                throw new InvalidDataException("SQLite не создал запрос сейфа.");
            }

            try { return new Statement(this, statement, finalize); }
            catch
            {
                _ = finalize(statement);
                throw;
            }
        }

        internal T Import<T>(string name) where T : Delegate =>
            Marshal.GetDelegateForFunctionPointer<T>(NativeLibrary.GetExport(library, name));

        public void Dispose()
        {
            if (connection != 0)
            {
                _ = close(connection);
                connection = 0;
            }
            if (library != 0)
            {
                NativeLibrary.Free(library);
                library = 0;
            }
        }
    }

    private sealed class Statement : IDisposable
    {
        private const int Row = 100;
        private const int Done = 101;
        private const int IntegerType = 1;
        private const int BlobType = 4;
        private nint handle;
        private readonly FinalizeFn finalize;
        private readonly StepFn step;
        private readonly BindBlobFn bind;
        private readonly ColumnNumberFn columnType;
        private readonly ColumnInt64Fn columnInteger;
        private readonly ColumnNumberFn columnBytes;
        private readonly ColumnBlobFn columnBlob;

        internal Statement(Sqlite owner, nint handle, FinalizeFn finalize)
        {
            this.handle = handle;
            this.finalize = finalize;
            step = owner.Import<StepFn>("sqlite3_step");
            bind = owner.Import<BindBlobFn>("sqlite3_bind_blob");
            columnType = owner.Import<ColumnNumberFn>("sqlite3_column_type");
            columnInteger = owner.Import<ColumnInt64Fn>("sqlite3_column_int64");
            columnBytes = owner.Import<ColumnNumberFn>("sqlite3_column_bytes");
            columnBlob = owner.Import<ColumnBlobFn>("sqlite3_column_blob");
        }

        // SQLITE_TRANSIENT передаёт SQLite его собственную копию уже зашифрованного значения.
        internal void Bind(int index, byte[] bytes)
        {
            var pinned = GCHandle.Alloc(bytes, GCHandleType.Pinned);
            try { Check(bind(handle, index, pinned.AddrOfPinnedObject(), bytes.Length, (nint)(-1)), "bind"); }
            finally { pinned.Free(); }
        }

        internal bool Step()
        {
            var result = step(handle);
            if (result is Row or Done) return result == Row;
            throw new IOException($"SQLite: сбой чтения или записи сейфа (step, {result}).");
        }

        internal long Integer(int column) => columnType(handle, column) == IntegerType
            ? columnInteger(handle, column)
            : throw new CryptographicException("Некорректное числовое поле сейфа.");

        internal byte[] Blob(int column, int minimum, int maximum)
        {
            if (columnType(handle, column) != BlobType)
                throw new CryptographicException("Некорректное двоичное поле сейфа.");
            var pointer = columnBlob(handle, column);
            var length = columnBytes(handle, column);
            if (pointer == 0 || length < minimum || length > maximum)
                throw new CryptographicException("Некорректный размер двоичного поля сейфа.");
            var bytes = new byte[length];
            Marshal.Copy(pointer, bytes, 0, length);
            return bytes;
        }

        public void Dispose()
        {
            if (handle == 0) return;
            _ = finalize(handle);
            handle = 0;
        }
    }

    private static void Check(int result, string operation)
    {
        if (result != 0) throw new IOException($"SQLite: сбой работы с сейфом ({operation}, {result}).");
    }

    // Не полагаемся на таблицу FieldMarshal после защиты сборки. Передаём SQLite буферы UTF-8 явно.
    private sealed class NativeUtf8(string value) : IDisposable
    {
        internal nint Address { get; private set; } = Marshal.StringToCoTaskMemUTF8(value);

        public void Dispose()
        {
            Marshal.FreeCoTaskMem(Address);
            Address = 0;
        }
    }

    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int OpenFn(nint path, out nint database, int flags, nint vfs);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int CloseFn(nint database);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ExecuteFn(nint database, nint sql, nint callback, nint state, out nint error);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void FreeFn(nint pointer);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int PrepareFn(nint database, nint sql, int length, out nint statement, nint tail);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int TimeoutFn(nint database, int milliseconds);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ChangesFn(nint database);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int FinalizeFn(nint statement);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int StepFn(nint statement);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int BindBlobFn(nint statement, int index, nint blob, int length, nint destructor);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int ColumnNumberFn(nint statement, int column);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate long ColumnInt64Fn(nint statement, int column);
    [Obfuscation(Exclude = true, ApplyToMembers = true), UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate nint ColumnBlobFn(nint statement, int column);
}
