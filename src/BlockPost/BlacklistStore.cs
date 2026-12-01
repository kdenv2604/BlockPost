namespace BlockPost;

public sealed record BlacklistEntry(string Fingerprint, DateTimeOffset AddedAt);

public sealed class BlacklistStore
{
    private const int PageSize = 100;
    private const UnixFileMode PrivateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private static readonly object InitializationLock = new();
    private static string? _sqliteLibraryPath;
    private static bool _sqliteReady;
    private readonly string _databasePath;

    private BlacklistStore(string databasePath) => _databasePath = databasePath;

    public static BlacklistStore OpenExternal(string databasePath, string sqliteLibraryPath) =>
        OpenExternal(databasePath, sqliteLibraryPath, create: true);

    public static BlacklistStore OpenExistingExternal(string databasePath, string sqliteLibraryPath) =>
        OpenExternal(databasePath, sqliteLibraryPath, create: false);

    private static BlacklistStore OpenExternal(string databasePath, string sqliteLibraryPath, bool create)
    {
        var path = Absolute(databasePath, nameof(databasePath));
        var library = Absolute(sqliteLibraryPath, nameof(sqliteLibraryPath));
        var relative = Path.GetRelativePath(AppContext.BaseDirectory, path);
        if (!Path.IsPathRooted(relative) && relative != ".." &&
            !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new ArgumentException("База должна находиться вне каталога приложения.", nameof(databasePath));

        var directory = VerifyPhysicalParents(path);
        VerifyPhysicalParents(library);
        VerifyRegularFile(library);
        if (!OperatingSystem.IsWindows() && File.GetUnixFileMode(directory) != PrivateDirectory)
            throw new InvalidOperationException("На Unix каталог базы должен иметь права 0700.");

        InitializeSqlite(library);
        if (create && !File.Exists(path))
        {
            // Создаём файл с закрытыми правами до первого обращения SQLite.
            // CreateNew не открывает существующий файл или символьную ссылку.
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = PrivateFile;
            try { using var file = new FileStream(path, options); }
            catch (IOException) when (File.Exists(path)) { }
        }
        VerifyRegularFile(path);
        if (!OperatingSystem.IsWindows() && File.GetUnixFileMode(path) != PrivateFile)
            throw new InvalidOperationException("На Unix база должна иметь права 0600.");

        using var connection = Sqlite.Open(path, create: false);
        if (create)
            connection.Exec("""
            CREATE TABLE IF NOT EXISTS blockpost_blacklist (
                fingerprint TEXT PRIMARY KEY NOT NULL CHECK (
                    length(fingerprint) = 71 AND substr(fingerprint, 1, 7) = 'SHA256:' AND
                    substr(fingerprint, 8) NOT GLOB '*[^0-9A-F]*'
                ),
                added_at_ms INTEGER NOT NULL
            ) STRICT, WITHOUT ROWID;
            """);
        else
            connection.Exec("SELECT fingerprint, added_at_ms FROM blockpost_blacklist LIMIT 0;");
        return new BlacklistStore(path);
    }

    public int Add(IEnumerable<string> fingerprints)
    {
        ArgumentNullException.ThrowIfNull(fingerprints);
        var entries = new HashSet<string>(StringComparer.Ordinal);
        int count = 0;
        foreach (var fingerprint in fingerprints)
        {
            if (++count > BlacklistKeys.MaximumImportLines)
                throw new FormatException("Слишком много ключей для одной операции.");
            entries.Add(BlacklistKeys.Normalize(fingerprint));
        }
        if (entries.Count == 0)
            return 0;

        using var connection = Sqlite.Open(_databasePath, create: false);
        connection.Exec("BEGIN IMMEDIATE;");
        int added = 0;
        long addedAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        foreach (var fingerprint in entries)
        {
            using var insert = connection.Prepare("""
                INSERT INTO blockpost_blacklist (fingerprint, added_at_ms) VALUES (?1, ?2)
                ON CONFLICT (fingerprint) DO NOTHING;
                """);
            insert.Bind(1, fingerprint);
            insert.Bind(2, addedAt);
            insert.Execute();
            added += connection.Changes;
        }
        // При исключении закрытие соединения откатит всю открытую транзакцию.
        connection.Exec("COMMIT;");
        return added;
    }

    public BlacklistEntry[] List(int page)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(page);
        using var connection = Sqlite.Open(_databasePath, create: false);
        using var query = connection.Prepare("""
            SELECT fingerprint, added_at_ms FROM blockpost_blacklist
            ORDER BY added_at_ms DESC, fingerprint
            LIMIT ?1 OFFSET ?2;
            """);
        query.Bind(1, PageSize);
        query.Bind(2, (long)page * PageSize);
        var entries = new List<BlacklistEntry>();
        while (query.Next())
            entries.Add(new BlacklistEntry(query.Text(0), DateTimeOffset.FromUnixTimeMilliseconds(query.Integer(1))));
        return entries.ToArray();
    }

    public bool Contains(string canonicalFingerprint)
    {
        if (!string.Equals(BlacklistKeys.Normalize(canonicalFingerprint), canonicalFingerprint, StringComparison.Ordinal))
            throw new ArgumentException("Ожидается канонический отпечаток.", nameof(canonicalFingerprint));
        // Каждая проверка читает актуальный список из внешней базы.
        using var connection = Sqlite.Open(_databasePath, create: false);
        using var query = connection.Prepare("SELECT 1 FROM blockpost_blacklist WHERE fingerprint = ?1;");
        query.Bind(1, canonicalFingerprint);
        return query.Next();
    }

    public ExchangeReplayStore OpenReplayStore(Guid installationId, bool initialize = false) =>
        new(_databasePath, installationId, initialize);

    public LearningStore OpenLearningStore(Guid installationId, TimeProvider? timeProvider = null) =>
        new(_databasePath, installationId, timeProvider ?? TimeProvider.System);

    public ManualTrustStore OpenManualTrustStore(Guid installationId) =>
        new(_databasePath, installationId);

    public TransferLimitStore OpenTransferLimitStore(Guid installationId) =>
        new(_databasePath, installationId);

    private static void InitializeSqlite(string library)
    {
        lock (InitializationLock)
        {
            if (_sqliteLibraryPath is null)
            {
                _sqliteLibraryPath = library;
                Sqlite.Initialize(library);
                _sqliteReady = true;
            }
            if (!_sqliteReady ||
                !string.Equals(_sqliteLibraryPath, library, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
                throw new InvalidOperationException("В процессе уже задана другая или недоступная библиотека SQLite.");
        }
    }

    private static string Absolute(string path, string parameter)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path, parameter);
        if (!Path.IsPathFullyQualified(path))
            throw new ArgumentException("Требуется абсолютный путь.", parameter);
        return Path.GetFullPath(path);
    }

    private static string VerifyPhysicalParents(string path)
    {
        var directory = Directory.GetParent(path) ??
            throw new ArgumentException("Файл должен находиться в существующем каталоге.", nameof(path));
        for (DirectoryInfo? parent = directory; parent is not null; parent = parent.Parent)
        {
            var flags = File.GetAttributes(parent.FullName);
            if ((flags & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                throw new InvalidOperationException("Родительские каталоги должны быть физическими.");
        }
        return directory.FullName;
    }

    private static void VerifyRegularFile(string path)
    {
        var flags = File.GetAttributes(path);
        if ((flags & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0)
            throw new InvalidOperationException("Требуется обычный файл без символьных ссылок.");
    }
}
