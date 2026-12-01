using System.Net;
using BlockPost.Exchange;

namespace BlockPost;

public sealed record LearningStatus(DateTimeOffset? EnabledAtUtc, DateTimeOffset? ExpiresAtUtc, bool IsActive);

public sealed record LearningCandidate(string Fingerprint, string SigningSpki, string Role, string Name,
    string? Address, string? ObservedIp, string Profile, DateTimeOffset FirstSeenUtc, DateTimeOffset LastSeenUtc,
    string[] Origins, string[] TcpRoutes);

/// <summary>Хранит окно обучения и выданный в нём допуск во внешней базе установки.</summary>
public sealed class LearningStore
{
    public const int CandidatePageSize = 100;
    private static readonly TimeSpan LearningDuration = TimeSpan.FromHours(72);
    private static readonly LearningStatus EmptyStatus = new(null, null, false);
    private readonly string _databasePath;
    private readonly string _installationId;
    private readonly TimeProvider _timeProvider;

    internal LearningStore(string databasePath, Guid installationId, TimeProvider timeProvider)
    {
        if (installationId == Guid.Empty)
            throw new ArgumentException("Нужен идентификатор установки.", nameof(installationId));
        _databasePath = databasePath;
        _installationId = installationId.ToString("D");
        _timeProvider = timeProvider;
    }

    public LearningStatus ReadStatus()
    {
        using var connection = Open();
        if (!HasSchema(connection))
            return EmptyStatus;

        var status = ReadWindow(connection);
        var now = _timeProvider.GetUtcNow();
        if (!status.IsActive || status.ExpiresAtUtc > now)
            return status;

        using var expire = connection.Prepare("""
            UPDATE blockpost_learning_state SET enabled = 0
            WHERE slot = 1 AND enabled = 1 AND enabled_at_utc_ticks = ?1 AND expires_at_utc_ticks = ?2;
            """);
        // Сохраняем факт завершения окна. Возврат часов назад не должен открыть его снова.
        expire.Bind(1, status.EnabledAtUtc!.Value.UtcTicks);
        expire.Bind(2, status.ExpiresAtUtc!.Value.UtcTicks);
        expire.Execute();
        return ReadWindow(connection);
    }

    public LearningStatus Enable() => Enable(LearningDuration);

    /// <summary>Открывает окно указанной длительности. Уже открытое окно сохраняет прежний срок.</summary>
    public LearningStatus Enable(TimeSpan duration) => Enable(duration, initialSetup: false);

    public void InitializeForFirstSetup() => Enable(LearningDuration, initialSetup: true);

    private LearningStatus Enable(TimeSpan duration, bool initialSetup)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(duration, TimeSpan.Zero);
        using var connection = Open();
        connection.Exec("BEGIN IMMEDIATE;");
        CreateSchema(connection);
        var now = _timeProvider.GetUtcNow().ToUniversalTime();
        if (duration.Ticks > DateTimeOffset.MaxValue.UtcTicks - now.UtcTicks)
            throw new ArgumentOutOfRangeException(nameof(duration));
        var status = ReadWindow(connection);
        // Повторное завершение настройки после сбоя сохраняет первое окно, даже если оно уже закрыто.
        if (status.EnabledAtUtc is null || (!initialSetup && (!status.IsActive || status.ExpiresAtUtc <= now)))
        {
            var expires = now.Add(duration);
            using var write = connection.Prepare("""
                INSERT INTO blockpost_learning_state (slot, enabled_at_utc_ticks, expires_at_utc_ticks, enabled)
                VALUES (1, ?1, ?2, 1)
                ON CONFLICT (slot) DO UPDATE SET enabled_at_utc_ticks = excluded.enabled_at_utc_ticks,
                    expires_at_utc_ticks = excluded.expires_at_utc_ticks, enabled = 1;
                """);
            write.Bind(1, now.UtcTicks);
            write.Bind(2, expires.UtcTicks);
            write.Execute();
            status = new LearningStatus(now, expires, true);
        }
        connection.Exec("COMMIT;");
        return status;
    }

    public LearningStatus Disable()
    {
        using var connection = Open();
        if (!HasSchema(connection))
            return EmptyStatus;
        connection.Exec("BEGIN IMMEDIATE;");
        connection.Exec("UPDATE blockpost_learning_state SET enabled = 0 WHERE slot = 1 AND enabled = 1;");
        var status = ReadWindow(connection);
        connection.Exec("COMMIT;");
        return status;
    }

    public LearningCandidate[] ListCandidates(int page = 0)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(page);
        using var connection = Open();
        if (!HasSchema(connection))
            return [];

        bool hasGrants = HasTable(connection, "blockpost_learning_route_grants");
        using var query = connection.Prepare($"""
            SELECT {CandidateColumns} FROM blockpost_learning_candidates AS candidate
            ORDER BY candidate.last_seen_utc_ticks DESC, candidate.fingerprint
            LIMIT ?1 OFFSET ?2;
            """);
        query.Bind(1, CandidatePageSize);
        query.Bind(2, (long)page * CandidatePageSize);
        var entries = new List<LearningCandidate>();
        while (query.Next())
            entries.Add(ReadCandidate(connection, query, hasGrants));
        return entries.ToArray();
    }

    public LearningCandidate? FindTrusted(string canonicalFingerprint)
    {
        RequireCanonicalFingerprint(canonicalFingerprint);

        using var connection = Open();
        if (!HasSchema(connection))
            return null;
        bool hasGrants = HasTable(connection, "blockpost_learning_route_grants");
        using var query = connection.Prepare($"""
            SELECT {CandidateColumns} FROM blockpost_learning_candidates AS candidate
            WHERE candidate.fingerprint = ?1;
            """);
        query.Bind(1, canonicalFingerprint);
        return query.Next() ? ReadCandidate(connection, query, hasGrants) : null;
    }

    /// <summary>Записывает предъявление ключа после проверки подписи, адресата и срока в протоколе.</summary>
    public bool TryRecordVerified(string signingSpki, string role, string name, string? address, string? observedIp,
        string profile, string requestId, long issuedAtUnixSeconds) =>
        TryRecordVerified(signingSpki, role, name, address, observedIp, profile, requestId, issuedAtUnixSeconds, null);

    /// <summary>Записывает подтверждённое знакомство и, если указан маршрут, одновременно выдаёт допуск к нему.</summary>
    public bool TryRecordVerified(string signingSpki, string role, string name, string? address, string? observedIp,
        string profile, string requestId, long issuedAtUnixSeconds, string? tcpRoute)
    {
        if (tcpRoute is not null)
            ArgumentException.ThrowIfNullOrWhiteSpace(tcpRoute);
        if (role is not (ExchangeProtocol.ClientRole or ExchangeProtocol.GatewayRole) ||
            string.IsNullOrWhiteSpace(name) || name.Length > 128 || name.Any(char.IsControl) ||
            address is { } host && (host.Length is 0 or > 260 || host.Any(char.IsControl)) ||
            observedIp is { } ip && !IPAddress.TryParse(ip, out _) ||
            string.IsNullOrWhiteSpace(profile) || profile.Length > 64 || profile.Any(char.IsControl) ||
            requestId is not { Length: 32 } || requestId.Any(c => c is not (>= '0' and <= '9' or >= 'a' and <= 'f')))
            throw new ArgumentException("Некорректные данные подтверждённого знакомства.");
        Span<byte> spki = stackalloc byte[384];
        if (signingSpki is not { Length: > 0 and <= 512 } ||
            !Convert.TryFromBase64String(signingSpki, spki, out int bytesRead) ||
            Convert.ToBase64String(spki[..bytesRead]) != signingSpki)
            throw new ArgumentException("Ожидается канонический открытый ключ Base64.", nameof(signingSpki));
        string fingerprint = BlacklistKeys.FromVerifiedSpki(spki[..bytesRead]);

        using var connection = Open();
        if (!HasSchema(connection))
            return false;
        connection.Exec("BEGIN IMMEDIATE;");
        if (!TryGetActiveTime(connection, out long now))
        {
            connection.Exec("COMMIT;");
            return false;
        }

        // Без явно переданного маршрута знакомство подтверждает только ключ и роль.
        using var insert = connection.Prepare("""
            INSERT INTO blockpost_learning_candidates (fingerprint, signing_spki, role, name, address, observed_ip,
                profile, first_seen_utc_ticks, last_seen_utc_ticks, request_id, issued_at_unix_seconds, origins, tcp_routes)
            SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9, ?10, '[]', '[]'
            WHERE NOT EXISTS (SELECT 1 FROM blockpost_blacklist WHERE fingerprint = ?1)
            ON CONFLICT (fingerprint) DO UPDATE SET name = excluded.name, address = excluded.address,
                observed_ip = excluded.observed_ip, last_seen_utc_ticks = max(last_seen_utc_ticks, excluded.last_seen_utc_ticks),
                request_id = excluded.request_id, issued_at_unix_seconds = excluded.issued_at_unix_seconds
            WHERE role = excluded.role AND profile = excluded.profile
                AND (excluded.issued_at_unix_seconds, excluded.request_id) > (issued_at_unix_seconds, request_id);
            """);
        insert.Bind(1, fingerprint);
        insert.Bind(2, signingSpki);
        insert.Bind(3, role);
        insert.Bind(4, name);
        insert.Bind(5, address ?? "");
        insert.Bind(6, observedIp ?? "");
        insert.Bind(7, profile);
        insert.Bind(8, now);
        insert.Bind(9, requestId);
        insert.Bind(10, issuedAtUnixSeconds);
        insert.Execute();
        bool recorded = connection.Changes != 0;
        if (recorded && tcpRoute is not null)
        {
            CreateGrantSchema(connection);
            InsertGrant(connection, fingerprint, "tcp", tcpRoute);
        }
        connection.Exec("COMMIT;");
        return recorded;
    }

    /// <summary>Подтверждает допуск к проверенному настроенному HTTP-маршруту или выдаёт его в окне обучения.</summary>
    public bool TryGrantHttp(string canonicalFingerprint, string origin) => TryGrantRoute(canonicalFingerprint, "http", origin);

    /// <summary>Подтверждает допуск к проверенному настроенному TCP-маршруту или выдаёт его в окне обучения.</summary>
    public bool TryGrantTcp(string canonicalFingerprint, string route) => TryGrantRoute(canonicalFingerprint, "tcp", route);

    private bool TryGrantRoute(string canonicalFingerprint, string kind, string route)
    {
        RequireCanonicalFingerprint(canonicalFingerprint);
        ArgumentException.ThrowIfNullOrWhiteSpace(route);
        using var connection = Open();
        if (!HasSchema(connection))
            return false;
        connection.Exec("BEGIN IMMEDIATE;");
        bool active = TryGetActiveTime(connection, out _);
        if (!HasTable(connection, "blockpost_learning_route_grants"))
        {
            if (!active)
            {
                connection.Exec("COMMIT;");
                return false;
            }
            CreateGrantSchema(connection);
        }

        bool eligible;
        bool granted;
        // Под одной блокировкой проверяем знакомство, блэклист и точный допуск.
        // Другой запрос мог успеть записать этот маршрут до дедлайна.
        using (var lookup = connection.Prepare("""
            SELECT EXISTS (SELECT 1 FROM blockpost_learning_route_grants WHERE fingerprint = ?1 AND kind = ?2 AND route = ?3)
            FROM blockpost_learning_candidates
            WHERE fingerprint = ?1 AND NOT EXISTS (SELECT 1 FROM blockpost_blacklist WHERE fingerprint = ?1);
            """))
        {
            lookup.Bind(1, canonicalFingerprint);
            lookup.Bind(2, kind);
            lookup.Bind(3, route);
            eligible = lookup.Next();
            granted = eligible && lookup.Integer(0) == 1;
        }

        if (active && eligible && !granted)
        {
            InsertGrant(connection, canonicalFingerprint, kind, route);
            granted = true;
        }
        connection.Exec("COMMIT;");
        return granted;
    }

    private static void InsertGrant(Sqlite connection, string fingerprint, string kind, string route)
    {
        using var insert = connection.Prepare("""
            INSERT INTO blockpost_learning_route_grants (fingerprint, kind, route) VALUES (?1, ?2, ?3)
            ON CONFLICT (fingerprint, kind, route) DO NOTHING;
            """);
        insert.Bind(1, fingerprint);
        insert.Bind(2, kind);
        insert.Bind(3, route);
        insert.Execute();
    }

    private bool TryGetActiveTime(Sqlite connection, out long now)
    {
        var status = ReadWindow(connection);
        now = _timeProvider.GetUtcNow().UtcTicks;
        if (!status.IsActive)
            return false;
        if (status.ExpiresAtUtc!.Value.UtcTicks > now)
            return true;

        connection.Exec("UPDATE blockpost_learning_state SET enabled = 0 WHERE slot = 1;");
        return false;
    }

    private static void RequireCanonicalFingerprint(string canonicalFingerprint)
    {
        if (!string.Equals(BlacklistKeys.Normalize(canonicalFingerprint), canonicalFingerprint, StringComparison.Ordinal))
            throw new ArgumentException("Ожидается канонический отпечаток.", nameof(canonicalFingerprint));
    }

    private Sqlite Open()
    {
        var connection = Sqlite.Open(_databasePath, create: false);
        try
        {
            ExchangeReplayStore.VerifyInstallation(connection, _installationId);
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static bool HasSchema(Sqlite connection) => HasTable(connection, "blockpost_learning_state");

    private static bool HasTable(Sqlite connection, string name)
    {
        using var query = connection.Prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1;");
        query.Bind(1, name);
        return query.Next();
    }

    private static LearningStatus ReadWindow(Sqlite connection)
    {
        using var query = connection.Prepare("""
            SELECT enabled_at_utc_ticks, expires_at_utc_ticks, enabled FROM blockpost_learning_state WHERE slot = 1;
            """);
        return query.Next()
            ? new LearningStatus(ReadUtc(query, 0), ReadUtc(query, 1), query.Integer(2) == 1)
            : EmptyStatus;
    }

    private const string CandidateColumns = """
        candidate.fingerprint, candidate.signing_spki, candidate.role, candidate.name, candidate.address,
        candidate.observed_ip, candidate.profile, candidate.first_seen_utc_ticks, candidate.last_seen_utc_ticks
        """;

    private static LearningCandidate ReadCandidate(Sqlite connection, Sqlite.Statement query, bool hasGrants)
    {
        string fingerprint = query.Text(0);
        var origins = new List<string>();
        var tcpRoutes = new List<string>();
        // Старые списки содержали все настройки шлюза и не доказывают, что узел обращался к маршруту.
        if (hasGrants)
        {
            using var grants = connection.Prepare("""
                SELECT kind, route FROM blockpost_learning_route_grants WHERE fingerprint = ?1 ORDER BY kind, route;
                """);
            grants.Bind(1, fingerprint);
            while (grants.Next())
                (grants.Text(0) == "http" ? origins : tcpRoutes).Add(grants.Text(1));
        }
        return new LearningCandidate(fingerprint, query.Text(1), query.Text(2), query.Text(3), OptionalText(query.Text(4)),
            OptionalText(query.Text(5)), query.Text(6), ReadUtc(query, 7), ReadUtc(query, 8), origins.ToArray(), tcpRoutes.ToArray());
    }

    private static string? OptionalText(string value) => value.Length == 0 ? null : value;

    private static DateTimeOffset ReadUtc(Sqlite.Statement statement, int column) =>
        new(statement.Integer(column), TimeSpan.Zero);

    private static void CreateSchema(Sqlite connection) => connection.Exec("""
        CREATE TABLE IF NOT EXISTS blockpost_learning_state (
            slot INTEGER PRIMARY KEY NOT NULL CHECK (slot = 1),
            enabled_at_utc_ticks INTEGER NOT NULL,
            expires_at_utc_ticks INTEGER NOT NULL CHECK (expires_at_utc_ticks > enabled_at_utc_ticks),
            enabled INTEGER NOT NULL CHECK (enabled IN (0, 1))
        ) STRICT, WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS blockpost_learning_candidates (
            fingerprint TEXT PRIMARY KEY NOT NULL,
            signing_spki TEXT NOT NULL,
            role TEXT NOT NULL,
            name TEXT NOT NULL,
            address TEXT NOT NULL,
            observed_ip TEXT NOT NULL,
            profile TEXT NOT NULL,
            first_seen_utc_ticks INTEGER NOT NULL,
            last_seen_utc_ticks INTEGER NOT NULL CHECK (last_seen_utc_ticks >= first_seen_utc_ticks),
            request_id TEXT NOT NULL,
            issued_at_unix_seconds INTEGER NOT NULL,
            origins TEXT NOT NULL,
            tcp_routes TEXT NOT NULL
        ) STRICT, WITHOUT ROWID;
        """);

    private static void CreateGrantSchema(Sqlite connection) => connection.Exec("""
        CREATE TABLE IF NOT EXISTS blockpost_learning_route_grants (
            fingerprint TEXT NOT NULL REFERENCES blockpost_learning_candidates(fingerprint),
            kind TEXT NOT NULL CHECK (kind IN ('http', 'tcp')),
            route TEXT NOT NULL,
            PRIMARY KEY (fingerprint, kind, route)
        ) STRICT, WITHOUT ROWID;
        """);
}
