namespace BlockPost;

/// <summary>Хранит заданные администратором лимиты в базе действующей установки.</summary>
public sealed class TransferLimitStore
{
    public const int Minimum = 1;
    public const int Maximum = 1024;
    public const int MinimumQueueMaximum = 0;
    public const int MaximumQueueMaximum = 4;
    public const int DefaultQueueMaximum = MaximumQueueMaximum;
    private readonly string databasePath;
    private readonly string installationId;

    internal TransferLimitStore(string databasePath, Guid installationId)
    {
        if (installationId == Guid.Empty)
            throw new ArgumentException("Нужен идентификатор установки.", nameof(installationId));
        this.databasePath = databasePath;
        this.installationId = installationId.ToString("D");
    }

    public (int? Maximum, int? QueueMaximum) Load()
    {
        using var connection = Sqlite.Open(databasePath, create: false);
        // Проверка схемы и чтение лимитов должны видеть один снимок базы.
        connection.Exec("BEGIN;");
        ExchangeReplayStore.VerifyInstallation(connection, installationId);
        using (var table = connection.Prepare(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'blockpost_transfer_limit';"))
        {
            if (!table.Next())
                return default;
        }

        // До первого сохранения в старой базе действует настройка очереди
        // из конфигурации, а сохранённый лимит активных передач сохраняется.
        bool hasQueue = HasQueueMaximum(connection);
        using var query = connection.Prepare(hasQueue
            ? "SELECT maximum, queue_maximum FROM blockpost_transfer_limit WHERE slot = 1;"
            : "SELECT maximum FROM blockpost_transfer_limit WHERE slot = 1;");
        if (!query.Next())
            return default;
        long maximum = query.Integer(0);
        if (maximum is < Minimum or > Maximum)
            throw new InvalidDataException("Сохранённый лимит параллельных передач недопустим.");
        if (!hasQueue)
            return ((int)maximum, null);
        long queueMaximum = query.Integer(1);
        if (queueMaximum is < MinimumQueueMaximum or > MaximumQueueMaximum)
            throw new InvalidDataException("Сохранённый лимит очереди передач недопустим.");
        return ((int)maximum, (int)queueMaximum);
    }

    public void Save(int maximum, int queueMaximum)
    {
        if (maximum is < Minimum or > Maximum)
            throw new ArgumentOutOfRangeException(nameof(maximum));
        if (queueMaximum is < MinimumQueueMaximum or > MaximumQueueMaximum)
            throw new ArgumentOutOfRangeException(nameof(queueMaximum));

        using var connection = Sqlite.Open(databasePath, create: false);
        connection.Exec("BEGIN IMMEDIATE;");
        ExchangeReplayStore.VerifyInstallation(connection, installationId);
        connection.Exec($$"""
            CREATE TABLE IF NOT EXISTS blockpost_transfer_limit (
                slot INTEGER PRIMARY KEY NOT NULL CHECK (slot = 1),
                maximum INTEGER NOT NULL CHECK (maximum BETWEEN {{Minimum}} AND {{Maximum}}),
                queue_maximum INTEGER NOT NULL DEFAULT {{DefaultQueueMaximum}}
                    CHECK (queue_maximum BETWEEN {{MinimumQueueMaximum}} AND {{MaximumQueueMaximum}})
            ) STRICT, WITHOUT ROWID;
            """);
        if (!HasQueueMaximum(connection))
        {
            connection.Exec($$"""
                ALTER TABLE blockpost_transfer_limit
                    ADD COLUMN queue_maximum INTEGER NOT NULL DEFAULT {{DefaultQueueMaximum}}
                        CHECK (queue_maximum BETWEEN {{MinimumQueueMaximum}} AND {{MaximumQueueMaximum}});
                """);
        }
        using var write = connection.Prepare("""
            INSERT INTO blockpost_transfer_limit (slot, maximum, queue_maximum)
            VALUES (1, ?1, ?2)
            ON CONFLICT (slot) DO UPDATE SET maximum = excluded.maximum, queue_maximum = excluded.queue_maximum;
            """);
        write.Bind(1, maximum);
        write.Bind(2, queueMaximum);
        write.Execute();
        connection.Exec("COMMIT;");
    }

    private static bool HasQueueMaximum(Sqlite connection)
    {
        using var column = connection.Prepare("""
            SELECT 1 FROM pragma_table_info('blockpost_transfer_limit') WHERE name = 'queue_maximum';
            """);
        return column.Next();
    }
}
