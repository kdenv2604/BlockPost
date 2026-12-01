namespace BlockPost;

/// <summary>Резервирует идентификатор запроса до единственной попытки отправки во внутренний сервис.</summary>
public sealed class ExchangeReplayStore
{
    private readonly string _databasePath;
    private readonly string _installationId;

    internal ExchangeReplayStore(string databasePath, Guid installationId, bool initialize)
    {
        if (installationId == Guid.Empty)
            throw new ArgumentException("Нужен идентификатор установки.", nameof(installationId));
        _databasePath = databasePath;
        _installationId = installationId.ToString("D");
        using var connection = Sqlite.Open(_databasePath, create: false);
        if (initialize)
            Initialize(connection);
        VerifyInstallation(connection, _installationId);
        connection.Exec("SELECT signer_key_id, request_id, expires_at FROM blockpost_exchange_replay LIMIT 0;");
    }

    private void Initialize(Sqlite connection)
    {
        connection.Exec("""
            BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS blockpost_exchange_identity (
                slot INTEGER PRIMARY KEY NOT NULL CHECK (slot = 1),
                installation_id TEXT NOT NULL
            ) STRICT, WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS blockpost_exchange_replay (
                signer_key_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (signer_key_id, request_id)
            ) STRICT, WITHOUT ROWID;
            """);
        using (var insert = connection.Prepare("""
            INSERT INTO blockpost_exchange_identity (slot, installation_id)
            VALUES (1, ?1) ON CONFLICT (slot) DO NOTHING;
            """))
        {
            insert.Bind(1, _installationId);
            insert.Execute();
        }
        VerifyInstallation(connection, _installationId);
        connection.Exec("COMMIT;");
    }

    public bool TryReserve(string verifiedSignerKeyId, string requestId, long expiresAt)
    {
        using var connection = Sqlite.Open(_databasePath, create: false);
        // Проверяем установку на том же соединении, которым резервируем запрос.
        VerifyInstallation(connection, _installationId);
        using var insert = connection.Prepare("""
            INSERT INTO blockpost_exchange_replay (signer_key_id, request_id, expires_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT (signer_key_id, request_id) DO NOTHING;
            """);
        insert.Bind(1, verifiedSignerKeyId);
        insert.Bind(2, requestId);
        insert.Bind(3, expiresAt);
        insert.Execute();
        // Автокоммит завершается до обращения к backend. После сбоя повтор
        // остаётся заблокированным даже при неизвестном результате отправки.
        return connection.Changes == 1;
    }

    internal static void VerifyInstallation(Sqlite connection, string installationId)
    {
        using var identity = connection.Prepare("SELECT installation_id FROM blockpost_exchange_identity WHERE slot = 1;");
        if (!identity.Next() || !string.Equals(identity.Text(0), installationId, StringComparison.Ordinal))
            throw new InvalidDataException("База обмена не соответствует установке BlockPost.");
    }
}
