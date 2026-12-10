using System.Globalization;
using System.Security.Cryptography;
using BlockPost;
using BlockPost.Security;

internal sealed class GatewayPeerPolicy(string databasePath, Guid installationId, TimeProvider? timeProvider = null)
{
    private const string FingerprintPrefix = "SHA384:";
    private const string ZeroSerial = "00000000000000000000";
    private readonly string _installationId = installationId != Guid.Empty ? installationId.ToString("D") :
        throw new ArgumentException("Требуется идентификатор установки Gateway.", nameof(installationId));
    private readonly TimeProvider _clock = timeProvider ?? TimeProvider.System;
    private readonly object _gate = new();
    private readonly Dictionary<string, HashSet<GatewayPeerLease>> _active = new(StringComparer.Ordinal);

    private sealed record VerifiedPeer(string OperationalFingerprint, string BlacklistFingerprint,
        string? RootFingerprint, ulong Serial, long NotAfterUnixSeconds);

    private sealed record Cancellation(GatewayPeerLease Lease, Task Completion, bool Start);

    public void Initialize()
    {
        using var db = Open();
        db.Exec("""
            CREATE TABLE IF NOT EXISTS gateway_peer_policy (
                installation_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL CHECK (length(fingerprint) = 103 AND substr(fingerprint, 1, 7) = 'SHA384:'
                    AND substr(fingerprint, 8) NOT GLOB '*[^0-9A-F]*'),
                revoked INTEGER NOT NULL CHECK (revoked IN (0, 1)),
                minimum_serial TEXT NOT NULL CHECK (length(minimum_serial) = 20
                    AND minimum_serial NOT GLOB '*[^0-9]*' AND minimum_serial <= '18446744073709551615'),
                PRIMARY KEY (installation_id, fingerprint)
            ) STRICT, WITHOUT ROWID;
            """);
    }

    public bool IsAllowed(string peerIdentity, GatewayRootClaims? root) => IsAllowed(ReadPeer(peerIdentity, root));

    public GatewayPeerLease? Acquire(string peerIdentity, GatewayRootClaims? root, CancellationToken token = default)
    {
        var peer = ReadPeer(peerIdentity, root);
        lock (_gate)
        {
            // Сверяем политику и регистрируем туннель под той же блокировкой,
            // которой команда отзыва сохраняет запрет и забирает активные туннели.
            if (token.IsCancellationRequested || !IsAllowed(peer))
                return null;

            var lease = new GatewayPeerLease(this, peer.OperationalFingerprint, peer.RootFingerprint, peer.Serial, token);
            Add(lease, peer.OperationalFingerprint);
            if (peer.RootFingerprint is { } rootFingerprint)
                Add(lease, rootFingerprint);
            return lease;
        }
    }

    // Эти два метода предназначены для административной команды при остановленном Gateway.
    public bool Revoke(string fingerprint)
    {
        RequireFingerprint(fingerprint);
        lock (_gate)
            return PersistRevocation(fingerprint);
    }

    public bool RaiseMinimumSerial(string fingerprint, ulong serial)
    {
        RequireFingerprint(fingerprint);
        lock (_gate)
            return PersistSerial(fingerprint, serial);
    }

    public Task<int> RevokeAndCancelAsync(string fingerprint)
    {
        RequireFingerprint(fingerprint);
        Cancellation[] cancellations;
        lock (_gate)
        {
            PersistRevocation(fingerprint);
            cancellations = ReserveCancellation(fingerprint);
        }
        return CancelAsync(cancellations);
    }

    public Task<int> RaiseMinimumSerialAndCancelAsync(string fingerprint, ulong serial)
    {
        RequireFingerprint(fingerprint);
        Cancellation[] cancellations;
        lock (_gate)
        {
            PersistSerial(fingerprint, serial);
            cancellations = ReserveCancellation(fingerprint, serial);
        }
        return CancelAsync(cancellations);
    }

    internal static bool IsRevoked(Sqlite db, string installationId, string fingerprint)
    {
        using var query = db.Prepare("""
            SELECT 1 FROM gateway_peer_policy WHERE installation_id = ?1 AND fingerprint = ?2 AND revoked = 1;
            """);
        query.Bind(1, installationId);
        query.Bind(2, fingerprint);
        return query.Next();
    }

    private bool IsAllowed(VerifiedPeer peer)
    {
        using var db = Open();
        using var query = db.Prepare("""
            SELECT NOT EXISTS (SELECT 1 FROM blockpost_blacklist WHERE fingerprint = ?2)
                AND NOT EXISTS (
                    SELECT 1 FROM gateway_peer_policy WHERE installation_id = ?1 AND
                        ((fingerprint = ?3 AND revoked = 1) OR
                         (fingerprint = ?4 AND (revoked = 1 OR minimum_serial > ?5)))
                );
            """);
        query.Bind(1, _installationId);
        query.Bind(2, peer.BlacklistFingerprint);
        query.Bind(3, peer.OperationalFingerprint);
        query.Bind(4, peer.RootFingerprint ?? string.Empty);
        query.Bind(5, FormatSerial(peer.Serial));
        return query.Next() && query.Integer(0) == 1 &&
            (peer.RootFingerprint is null || peer.NotAfterUnixSeconds > _clock.GetUtcNow().ToUnixTimeSeconds());
    }

    private bool PersistRevocation(string fingerprint)
    {
        using var db = Open();
        db.Exec("BEGIN IMMEDIATE;");
        using var command = db.Prepare("""
            INSERT INTO gateway_peer_policy (installation_id, fingerprint, revoked, minimum_serial)
            VALUES (?1, ?2, 1, ?3)
            ON CONFLICT (installation_id, fingerprint) DO UPDATE SET revoked = 1 WHERE revoked = 0;
            """);
        command.Bind(1, _installationId);
        command.Bind(2, fingerprint);
        command.Bind(3, ZeroSerial);
        command.Execute();
        bool changed = db.Changes == 1;

        using (var schema = db.Prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'gateway_learned_peers';"))
        {
            if (schema.Next())
            {
                using var delete = db.Prepare("""
                    DELETE FROM gateway_learned_peers WHERE installation_id = ?1 AND fingerprint = ?2;
                    """);
                delete.Bind(1, _installationId);
                delete.Bind(2, fingerprint);
                delete.Execute();
            }
        }

        db.Exec("COMMIT;");
        return changed;
    }

    private bool PersistSerial(string fingerprint, ulong serial)
    {
        using var db = Open();
        db.Exec("BEGIN IMMEDIATE;");
        ulong previous = 0;
        using (var query = db.Prepare("SELECT minimum_serial FROM gateway_peer_policy WHERE installation_id = ?1 AND fingerprint = ?2;"))
        {
            query.Bind(1, _installationId);
            query.Bind(2, fingerprint);
            if (query.Next())
                previous = ulong.Parse(query.Text(0), NumberStyles.None, CultureInfo.InvariantCulture);
        }
        if (serial < previous)
            throw new InvalidOperationException("Минимальный номер привязки Gateway уменьшать нельзя.");

        if (serial != previous)
        {
            using var command = db.Prepare("""
                INSERT INTO gateway_peer_policy (installation_id, fingerprint, revoked, minimum_serial) VALUES (?1, ?2, 0, ?3)
                ON CONFLICT (installation_id, fingerprint) DO UPDATE SET minimum_serial = excluded.minimum_serial;
                """);
            command.Bind(1, _installationId);
            command.Bind(2, fingerprint);
            command.Bind(3, FormatSerial(serial));
            command.Execute();
        }
        db.Exec("COMMIT;");
        return serial != previous;
    }

    private void Add(GatewayPeerLease lease, string fingerprint)
    {
        if (!_active.TryGetValue(fingerprint, out var leases))
            _active.Add(fingerprint, leases = []);
        leases.Add(lease);
    }

    private bool Remove(GatewayPeerLease lease, string fingerprint)
    {
        if (!_active.TryGetValue(fingerprint, out var leases) || !leases.Remove(lease))
            return false;
        if (leases.Count == 0)
            _active.Remove(fingerprint);
        return true;
    }

    internal void Release(GatewayPeerLease lease)
    {
        lock (_gate)
        {
            if (!Remove(lease, lease.OperationalFingerprint))
                return;
            if (lease.RootFingerprint is { } root)
                Remove(lease, root);
        }
        lease.ReleaseSource();
    }

    private Cancellation[] ReserveCancellation(string fingerprint, ulong? minimumSerial = null)
    {
        if (!_active.TryGetValue(fingerprint, out var leases))
            return [];

        var pending = new List<Cancellation>();
        foreach (var lease in leases)
        {
            if (minimumSerial is { } floor && (lease.RootFingerprint != fingerprint || lease.Serial >= floor))
                continue;
            var (completion, start) = lease.ReserveCancellation();
            pending.Add(new Cancellation(lease, completion, start));
        }
        return pending.ToArray();
    }

    private static async Task<int> CancelAsync(Cancellation[] cancellations)
    {
        // Расцепление транспорта может выполнить произвольный callback. Резервируем
        // отмену под блокировкой, а все callback запускаем после выхода из неё.
        foreach (var cancellation in cancellations)
            if (cancellation.Start)
                _ = cancellation.Lease.CancelReservedAsync();
        await Task.WhenAll(cancellations.Select(cancellation => cancellation.Completion));
        return cancellations.Length;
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

    private static VerifiedPeer ReadPeer(string peerIdentity, GatewayRootClaims? root)
    {
        byte[] operational = GatewayPeerIdentity.Parse(peerIdentity);
        string operationalFingerprint = GatewayPeerIdentity.GetFingerprint(operational);
        string blacklistFingerprint = "SHA256:" + Convert.ToHexString(SHA256.HashData(operational));
        if (root is null)
            return new VerifiedPeer(operationalFingerprint, blacklistFingerprint, null, 0, 0);

        byte[] rootIdentity = GatewayPeerIdentity.ParseReference(root.Identity);
        if (rootIdentity.Length != GatewayRotationProof.RootIdentitySize || root.Serial == 0 || root.NotAfterUnixSeconds <= 0)
            throw new InvalidDataException("Недопустимая корневая привязка Gateway.");
        return new VerifiedPeer(operationalFingerprint, blacklistFingerprint, GatewayPeerIdentity.GetFingerprint(rootIdentity),
            root.Serial, root.NotAfterUnixSeconds);
    }

    // SQLite INTEGER знаковый. Строки одинаковой длины сохраняют порядок всего диапазона u64.
    private static string FormatSerial(ulong serial) => serial.ToString("D20", CultureInfo.InvariantCulture);

    private static void RequireFingerprint(string fingerprint)
    {
        if (fingerprint is null || fingerprint.Length != FingerprintPrefix.Length + 2 * SHA384.HashSizeInBytes ||
            !fingerprint.StartsWith(FingerprintPrefix, StringComparison.Ordinal) ||
            fingerprint.AsSpan(FingerprintPrefix.Length).IndexOfAnyExcept("0123456789ABCDEF") >= 0)
            throw new FormatException("Требуется полный канонический отпечаток SHA384.");
    }
}

internal sealed class GatewayPeerLease : IDisposable
{
    private readonly GatewayPeerPolicy _owner;
    private readonly CancellationTokenSource _source;
    private TaskCompletionSource? _revocation;

    internal GatewayPeerLease(GatewayPeerPolicy owner, string operationalFingerprint, string? rootFingerprint, ulong serial,
        CancellationToken token)
    {
        _owner = owner;
        _source = CancellationTokenSource.CreateLinkedTokenSource(token);
        OperationalFingerprint = operationalFingerprint;
        RootFingerprint = rootFingerprint;
        Serial = serial;
        Token = _source.Token;
    }

    public CancellationToken Token { get; }
    internal string OperationalFingerprint { get; }
    internal string? RootFingerprint { get; }
    internal ulong Serial { get; }

    internal (Task Completion, bool Start) ReserveCancellation()
    {
        if (_revocation is not null)
            return (_revocation.Task, false);
        _revocation = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        return (_revocation.Task, true);
    }

    internal async Task CancelReservedAsync()
    {
        TaskCompletionSource revocation = _revocation!;
        try
        {
            await _source.CancelAsync();
            revocation.SetResult();
        }
        catch (Exception error)
        {
            revocation.SetException(error);
        }
    }

    internal void ReleaseSource()
    {
        if (_revocation is null)
        {
            _source.Dispose();
            return;
        }

        // Dispose туннеля может прийти до запуска зарезервированной отмены.
        // До завершения её callback источник токена должен оставаться доступен.
        _ = _revocation.Task.ContinueWith(static (_, state) => ((CancellationTokenSource)state!).Dispose(), _source,
            CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    public void Dispose() => _owner.Release(this);
}
