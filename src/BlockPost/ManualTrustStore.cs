namespace BlockPost;

/// <summary>Допуски, добавленные администратором в базе конкретной установки.</summary>
public sealed class ManualTrustStore
{
    private readonly string _databasePath;
    private readonly string _installationId;

    internal ManualTrustStore(string databasePath, Guid installationId)
    {
        if (installationId == Guid.Empty)
            throw new ArgumentException("Требуется идентификатор установки.", nameof(installationId));
        _databasePath = databasePath;
        _installationId = installationId.ToString("D");
    }

    public string? Find(string keyId)
    {
        try
        {
            using var db = Sqlite.Open(_databasePath, create: false);
            ExchangeReplayStore.VerifyInstallation(db, _installationId);
            using var table = db.Prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'blockpost_manual_trust';");
            if (!table.Next())
                return null;
            using var entry = db.Prepare("SELECT entry FROM blockpost_manual_trust WHERE key_id = ?1;");
            entry.Bind(1, keyId);
            return entry.Next() ? entry.Text(0) : null;
        }
        catch (SqliteException error) { throw new IOException("Реестр допусков недоступен.", error); }
    }

    public bool Add(string keyId, string fingerprint, string entry)
    {
        try
        {
            using var db = Sqlite.Open(_databasePath, create: false);
            db.Exec("BEGIN IMMEDIATE;");
            ExchangeReplayStore.VerifyInstallation(db, _installationId);
            db.Exec("""
                CREATE TABLE IF NOT EXISTS blockpost_manual_trust (
                    key_id TEXT NOT NULL PRIMARY KEY,
                    entry TEXT NOT NULL
                ) STRICT, WITHOUT ROWID;
                """);
            // Блэклист и ручной допуск проверяются в одной транзакции.
            using (var insert = db.Prepare("""
                INSERT INTO blockpost_manual_trust (key_id, entry)
                SELECT ?1, ?3 WHERE NOT EXISTS (SELECT 1 FROM blockpost_blacklist WHERE fingerprint = ?2)
                ON CONFLICT (key_id) DO NOTHING;
                """))
            {
                insert.Bind(1, keyId);
                insert.Bind(2, BlacklistKeys.Normalize(fingerprint));
                insert.Bind(3, entry);
                insert.Execute();
            }
            bool inserted = db.Changes == 1;
            db.Exec("COMMIT;");
            return inserted;
        }
        catch (SqliteException error) { throw new IOException("Реестр допусков недоступен.", error); }
    }
}
