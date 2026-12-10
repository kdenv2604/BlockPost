using System.Net;
using System.Security.Cryptography;
using BlockPost;
using BlockPost.Exchange;

internal sealed record GatewayLearningWindow(long Epoch, DateTimeOffset EnabledAtUtc, DateTimeOffset ExpiresAtUtc);

internal sealed record GatewayLearnedPeer(string Direction, string Endpoint, string Route, string Fingerprint,
    bool IsPending, DateTimeOffset FirstSeenUtc);

internal enum GatewayLearningAdmission { Pending, Rejected, Conflict }

internal sealed class GatewayLearningStore(string databasePath, Guid installationId, TimeProvider? timeProvider = null)
{
    private static readonly TimeSpan MaximumDuration = TimeSpan.FromHours(1);
    private readonly string _installationId = installationId != Guid.Empty ? installationId.ToString("D") :
        throw new ArgumentException("Требуется идентификатор установки Gateway.", nameof(installationId));
    private readonly TimeProvider _clock = timeProvider ?? TimeProvider.System;

    private sealed record StoredWindow(GatewayLearningWindow Window, bool Enabled, string Networks)
    {
        public bool IsActive(DateTimeOffset now) => Enabled && Window.EnabledAtUtc <= now && now < Window.ExpiresAtUtc;
    }

    public void Initialize()
    {
        using var db = Open();
        db.Exec("""
            BEGIN IMMEDIATE;
            CREATE TABLE IF NOT EXISTS gateway_learning_windows (
                installation_id TEXT PRIMARY KEY NOT NULL,
                epoch INTEGER NOT NULL CHECK (epoch > 0),
                enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
                enabled_at_utc_ticks INTEGER NOT NULL,
                expires_at_utc_ticks INTEGER NOT NULL CHECK (expires_at_utc_ticks > enabled_at_utc_ticks),
                source_networks TEXT NOT NULL
            ) STRICT, WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS gateway_learned_peers (
                installation_id TEXT NOT NULL,
                direction TEXT NOT NULL CHECK (direction IN ('incoming', 'outgoing')),
                endpoint TEXT NOT NULL,
                route TEXT NOT NULL,
                peer_identity TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('pending', 'approved')),
                first_seen_utc_ticks INTEGER NOT NULL,
                PRIMARY KEY (installation_id, direction, endpoint, route)
            ) STRICT, WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS gateway_pending_fingerprints
                ON gateway_learned_peers (installation_id, fingerprint) WHERE state = 'pending';
            COMMIT;
            """);
    }

    public GatewayLearningWindow? ReadStatus()
    {
        using var db = Open();
        var stored = ReadWindow(db);
        if (stored is not { Enabled: true })
            return null;
        if (stored.IsActive(_clock.GetUtcNow()))
            return stored.Window;

        // Истечение срока сохраняется в БД. Повторно читаем эпоху под блокировкой,
        // чтобы не закрыть окно, которое другой процесс успел открыть заново.
        return Write(db, () => ActiveWindow(db, _clock.GetUtcNow())?.Window);
    }

    public GatewayLearningWindow Enable(TimeSpan duration, string sources)
    {
        if (duration <= TimeSpan.Zero || duration > MaximumDuration)
            throw new ArgumentOutOfRangeException(nameof(duration), "Окно знакомства должно быть не дольше одного часа.");

        string networks = string.Join(',', ParseNetworks(sources).Select(network => network.ToString())
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
        using var db = Open();
        return Write(db, () =>
        {
            DateTimeOffset now = _clock.GetUtcNow();
            var stored = ReadWindow(db);
            if (stored?.IsActive(now) == true)
            {
                if (!string.Equals(stored.Networks, networks, StringComparison.Ordinal))
                    throw new InvalidOperationException("Закройте текущее окно знакомства перед изменением списка сетей.");
                return stored.Window;
            }

            var window = new GatewayLearningWindow(checked((stored?.Window.Epoch ?? 0) + 1), now, now.Add(duration));
            using var command = db.Prepare("""
                INSERT INTO gateway_learning_windows
                    (installation_id, epoch, enabled, enabled_at_utc_ticks, expires_at_utc_ticks, source_networks)
                VALUES (?1, ?2, 1, ?3, ?4, ?5)
                ON CONFLICT (installation_id) DO UPDATE SET epoch = excluded.epoch, enabled = 1,
                    enabled_at_utc_ticks = excluded.enabled_at_utc_ticks,
                    expires_at_utc_ticks = excluded.expires_at_utc_ticks, source_networks = excluded.source_networks;
                """);
            command.Bind(1, _installationId);
            command.Bind(2, window.Epoch);
            command.Bind(3, window.EnabledAtUtc.UtcTicks);
            command.Bind(4, window.ExpiresAtUtc.UtcTicks);
            command.Bind(5, networks);
            command.Execute();
            return window;
        });
    }

    public void Disable()
    {
        using var db = Open();
        CloseWindow(db);
    }

    public GatewayLearningAdmission TryStage(long epoch, string direction, string endpoint, string route,
        string peerIdentity, IPAddress? source = null)
    {
        RequireBinding(direction, endpoint, route);
        string fingerprint = GatewayPeerIdentity.GetFingerprint(GatewayPeerIdentity.ParseReference(peerIdentity));
        if (source is { IsIPv4MappedToIPv6: true })
            source = source.MapToIPv4();
        using var db = Open();
        return Write(db, () =>
        {
            DateTimeOffset now = _clock.GetUtcNow();
            var window = ActiveWindow(db, now);
            if (GatewayPeerPolicy.IsRevoked(db, _installationId, fingerprint) ||
                window?.Window.Epoch != epoch || direction == "incoming" &&
                (source is null || endpoint != source.ToString() ||
                    !ParseNetworks(window.Networks).Any(network => network.Contains(source))))
                return GatewayLearningAdmission.Rejected;

            // Одна привязка маршрута может принадлежать только одному ключу. Поздний
            // запрос не меняет ни подтверждённый ключ, ни уже показанного кандидата.
            using var insert = db.Prepare("""
                INSERT INTO gateway_learned_peers
                    (installation_id, direction, endpoint, route, peer_identity, fingerprint, state, first_seen_utc_ticks)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7)
                ON CONFLICT (installation_id, direction, endpoint, route) DO NOTHING;
                """);
            BindBinding(insert, direction, endpoint, route);
            insert.Bind(5, peerIdentity);
            insert.Bind(6, fingerprint);
            insert.Bind(7, now.UtcTicks);
            insert.Execute();
            if (db.Changes == 1)
                return GatewayLearningAdmission.Pending;

            using var existing = db.Prepare("""
                SELECT peer_identity, state FROM gateway_learned_peers
                WHERE installation_id = ?1 AND direction = ?2 AND endpoint = ?3 AND route = ?4;
                """);
            BindBinding(existing, direction, endpoint, route);
            if (!existing.Next())
                throw new InvalidDataException("Исчезла запись привязки Gateway.");
            if (!string.Equals(existing.Text(0), peerIdentity, StringComparison.Ordinal))
                return GatewayLearningAdmission.Conflict;
            return existing.Text(1) == "pending" ? GatewayLearningAdmission.Pending : GatewayLearningAdmission.Rejected;
        });
    }

    public string? FindApproved(string direction, string endpoint, string route)
    {
        RequireBinding(direction, endpoint, route);
        using var db = Open();
        using var query = db.Prepare("""
            SELECT peer_identity FROM gateway_learned_peers
            WHERE installation_id = ?1 AND direction = ?2 AND endpoint = ?3 AND route = ?4 AND state = 'approved';
            """);
        BindBinding(query, direction, endpoint, route);
        return query.Next() ? query.Text(0) : null;
    }

    public GatewayLearnedPeer[] ListPeers(bool pendingOnly = false)
    {
        using var db = Open();
        using var query = db.Prepare("""
            SELECT direction, endpoint, route, fingerprint, state, first_seen_utc_ticks
            FROM gateway_learned_peers WHERE installation_id = ?1 AND (?2 = 0 OR state = 'pending')
            ORDER BY direction, endpoint, route;
            """);
        query.Bind(1, _installationId);
        query.Bind(2, pendingOnly ? 1 : 0);
        var peers = new List<GatewayLearnedPeer>();
        while (query.Next())
            peers.Add(new GatewayLearnedPeer(query.Text(0), query.Text(1), query.Text(2), query.Text(3),
                query.Text(4) == "pending", new DateTimeOffset(query.Integer(5), TimeSpan.Zero)));
        return peers.ToArray();
    }

    public int Approve(string fingerprint) => Resolve(fingerprint, """
        UPDATE gateway_learned_peers SET state = 'approved'
        WHERE installation_id = ?1 AND fingerprint = ?2 AND state = 'pending';
        """);

    public int Reject(string fingerprint) => Resolve(fingerprint, """
        DELETE FROM gateway_learned_peers
        WHERE installation_id = ?1 AND fingerprint = ?2 AND state = 'pending';
        """);

    private int Resolve(string fingerprint, string sql)
    {
        const string prefix = "SHA384:";
        if (fingerprint is null || fingerprint.Length != prefix.Length + 2 * SHA384.HashSizeInBytes ||
            !fingerprint.StartsWith(prefix, StringComparison.Ordinal) ||
            fingerprint.AsSpan(prefix.Length).IndexOfAnyExcept("0123456789ABCDEF") >= 0)
            throw new FormatException("Требуется полный канонический отпечаток SHA384.");
        using var db = Open();
        int? changed = Write<int?>(db, () =>
        {
            if (ActiveWindow(db, _clock.GetUtcNow()) is not null)
                return null;
            using var command = db.Prepare(sql);
            command.Bind(1, _installationId);
            command.Bind(2, fingerprint);
            command.Execute();
            return db.Changes;
        });
        return changed ?? throw new InvalidOperationException("Закройте окно знакомства перед вынесением решения.");
    }

    private StoredWindow? ActiveWindow(Sqlite db, DateTimeOffset now)
    {
        var stored = ReadWindow(db);
        if (stored is not { Enabled: true })
            return null;
        if (stored.IsActive(now))
            return stored;
        CloseWindow(db);
        return null;
    }

    private StoredWindow? ReadWindow(Sqlite db)
    {
        using var query = db.Prepare("""
            SELECT epoch, enabled_at_utc_ticks, expires_at_utc_ticks, enabled, source_networks
            FROM gateway_learning_windows WHERE installation_id = ?1;
            """);
        query.Bind(1, _installationId);
        if (!query.Next())
            return null;
        var window = new GatewayLearningWindow(query.Integer(0), new DateTimeOffset(query.Integer(1), TimeSpan.Zero),
            new DateTimeOffset(query.Integer(2), TimeSpan.Zero));
        return new StoredWindow(window, query.Integer(3) == 1, query.Text(4));
    }

    private void CloseWindow(Sqlite db)
    {
        using var update = db.Prepare("""
            UPDATE gateway_learning_windows SET enabled = 0 WHERE installation_id = ?1 AND enabled = 1;
            """);
        update.Bind(1, _installationId);
        update.Execute();
    }

    private Sqlite Open()
    {
        var db = Sqlite.Open(databasePath, create: false);
        try
        {
            ExchangeReplayStore.VerifyInstallation(db, _installationId);
            return db;
        }
        catch
        {
            db.Dispose();
            throw;
        }
    }

    private static T Write<T>(Sqlite db, Func<T> operation)
    {
        // CLI и работающий шлюз используют разные процессы. Блокировка SQLite
        // делает проверку эпохи и изменение допуска одной операцией.
        db.Exec("BEGIN IMMEDIATE;");
        T result = operation();
        db.Exec("COMMIT;");
        return result;
    }

    private void BindBinding(Sqlite.Statement command, string direction, string endpoint, string route)
    {
        command.Bind(1, _installationId);
        command.Bind(2, direction);
        command.Bind(3, endpoint);
        command.Bind(4, route);
    }

    private static void RequireBinding(string direction, string endpoint, string route)
    {
        if (direction is not ("incoming" or "outgoing") ||
            endpoint is not { Length: > 0 and <= 2048 } || endpoint.Any(char.IsControl) ||
            route is not { Length: > 0 and <= 512 })
            throw new InvalidDataException("Недопустимая привязка маршрута Gateway.");
        GatewaySecureTunnel.RequireRoute(route);
    }

    private static IPNetwork[] ParseNetworks(string sources) =>
        sources.Split(',', StringSplitOptions.TrimEntries).Select(LocalRelaySettings.ParseSource).ToArray();
}
