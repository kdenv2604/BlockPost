using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BlockPost.Audit;

public enum ConnectionOutcome { Allowed, Rejected, Blocked }

public enum ConnectionRejectionReason
{
    InvalidEnvelope, InvalidSignature, Blocklisted, UnknownPeer, AccessDenied,
    RoleMismatch, UnknownProfile, ProfileDisabled, ProfileNotAllowed, Replay,
    InvalidRecipient, InvalidRoute, InvalidCiphertext, Unavailable, PendingApproval
}

public enum ConnectionPeerRole { Gateway, Client }

/// <summary>Сведения из проверенной подписи и записи допуска.</summary>
public sealed record VerifiedConnectionPeer(
    string Fingerprint, ConnectionPeerRole? Role = null, string? Name = null, string? Address = null);

public sealed record ConnectionJournalEntry(
    Guid Id, DateTimeOffset OccurredAtUtc, string? DirectIp, string? ForwardedIp,
    ConnectionOutcome Outcome, ConnectionRejectionReason? RejectionReason,
    VerifiedConnectionPeer? Peer, string? ProtectionProfile);

public sealed record ConnectionJournalFilter(
    IPAddress? ObservedIp = null, string? PeerNameOrAddress = null, string? Fingerprint = null,
    DateTimeOffset? FromUtc = null, DateTimeOffset? BeforeUtc = null, ConnectionOutcome? Outcome = null);

public sealed record ConnectionJournalPage(
    IReadOnlyList<ConnectionJournalEntry> Entries, long? NextOffset, bool HasIncompleteTail);

public sealed class DailyConnectionJournal
{
    public const int MaximumPageSize = 200;
    private const int MaximumLineBytes = 4096;
    private const int MaximumScanBytes = 4 * 1024 * 1024;
    private const UnixFileMode PrivateDirectory = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 4,
        Converters = { new JsonStringEnumConverter<ConnectionOutcome>(allowIntegerValues: false),
            new JsonStringEnumConverter<ConnectionRejectionReason>(allowIntegerValues: false),
            new JsonStringEnumConverter<ConnectionPeerRole>(allowIntegerValues: false) }
    };

    private readonly string _directory;
    private readonly TimeZoneInfo _timeZone;
    private static readonly ConcurrentDictionary<string, object> DirectoryLocks = new(
        OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
    private readonly object _appendLock;

    public DailyConnectionJournal(string directory, TimeZoneInfo timeZone)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ArgumentNullException.ThrowIfNull(timeZone);
        if (!Path.IsPathFullyQualified(directory))
            throw new ArgumentException("Требуется абсолютный путь к журналу.", nameof(directory));

        _directory = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
        var relative = Path.GetRelativePath(AppContext.BaseDirectory, _directory);
        if (!Path.IsPathRooted(relative) && relative != ".." &&
            !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new ArgumentException("Журнал должен находиться вне каталога приложения.", nameof(directory));

        for (DirectoryInfo? parent = new DirectoryInfo(_directory); parent is not null; parent = parent.Parent)
        {
            var attributes = File.GetAttributes(parent.FullName);
            if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                throw new InvalidOperationException("Каталог журнала и его родители должны быть физическими.");
        }

        if (!OperatingSystem.IsWindows() && File.GetUnixFileMode(_directory) != PrivateDirectory)
            throw new InvalidOperationException("На Unix каталог журнала должен иметь права 0700.");
        _timeZone = timeZone;
        _appendLock = DirectoryLocks.GetOrAdd(_directory, static _ => new object());
    }

    public ConnectionJournalEntry Append(DateTimeOffset occurredAt, ConnectionSource source, ConnectionOutcome outcome,
        ConnectionRejectionReason? reason = null, VerifiedConnectionPeer? peer = null,
        string? protectionProfile = null, Guid? eventId = null)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (!Enum.IsDefined(outcome) || reason is { } code && !Enum.IsDefined(code) ||
            (outcome == ConnectionOutcome.Allowed) != (reason is null) ||
            (outcome == ConnectionOutcome.Blocked) != (reason == ConnectionRejectionReason.Blocklisted))
            throw new ArgumentException("Результат и причина обращения не согласованы.", nameof(reason));

        if (outcome == ConnectionOutcome.Allowed && peer?.Role is null ||
            outcome == ConnectionOutcome.Blocked && peer is null ||
            reason == ConnectionRejectionReason.InvalidSignature && peer is not null)
            throw new ArgumentException("Сведения о проверенном узле не соответствуют результату проверки.", nameof(peer));

        if (peer is not null)
        {
            string fingerprint = peer.Fingerprint;
            bool sha256 = fingerprint is { Length: 71 } && fingerprint.StartsWith("SHA256:", StringComparison.Ordinal);
            bool sha384 = fingerprint is { Length: 103 } && fingerprint.StartsWith("SHA384:", StringComparison.Ordinal);
            if ((!sha256 && !sha384) || fingerprint.AsSpan(7).IndexOfAnyExcept("0123456789ABCDEF") >= 0)
                throw new ArgumentException("Требуется канонический отпечаток проверенного ключа.", nameof(peer));
            if (peer.Role is { } role && !Enum.IsDefined(role) ||
                peer.Name is { } name && (name.Length is 0 or > 128 || name.Any(char.IsControl)) ||
                peer.Address is { } address && !IsNodeAddress(address))
                throw new ArgumentException("Некорректны сведения о проверенном узле.", nameof(peer));
        }

        if (protectionProfile is { } profile && (profile.Length is 0 or > 96 ||
            profile.Any(character => !char.IsAsciiLetterOrDigit(character) && character is not ('.' or '-' or '_' or ':'))))
            throw new ArgumentException("Некорректен идентификатор профиля защиты.", nameof(protectionProfile));
        if (eventId == Guid.Empty)
            throw new ArgumentException("Требуется непустой идентификатор события.", nameof(eventId));

        var entry = new ConnectionJournalEntry(eventId ?? Guid.NewGuid(), occurredAt.ToUniversalTime(),
            CanonicalIp(source.DirectIp), CanonicalIp(source.ForwardedIp), outcome, reason, peer, protectionProfile);
        var line = JsonSerializer.SerializeToUtf8Bytes(entry, Json);
        if (line.Length >= MaximumLineBytes)
            throw new ArgumentException("Запись журнала превышает допустимый размер.");
        Array.Resize(ref line, line.Length + 1);
        line[^1] = (byte)'\n';

        var date = DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(entry.OccurredAtUtc, _timeZone).DateTime);
        lock (_appendLock)
        {
            // Блокировка файла отделяет независимые экземпляры, а процессная блокировка
            // сериализует запросы к одному экземпляру журнала без потери строк.
            using var writer = OpenForWrite(Path.Combine(_directory, ".writer.lock"), FileShare.None);
            using var output = OpenForWrite(PathFor(date), FileShare.ReadWrite);
            if (output.Length > 0)
            {
                output.Seek(-1, SeekOrigin.End);
                if (output.ReadByte() != '\n')
                    throw new InvalidDataException("В журнале есть незавершённая строка. Требуется проверить файл.");
            }
            output.Write(line);
            output.Flush(flushToDisk: true);
        }

        return entry;
    }

    public ConnectionJournalPage ReadPage(DateOnly date, ConnectionJournalFilter filter, long offset, int limit)
    {
        ArgumentNullException.ThrowIfNull(filter);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if (limit is < 1 or > MaximumPageSize)
            throw new ArgumentOutOfRangeException(nameof(limit));
        if (filter.FromUtc >= filter.BeforeUtc)
            throw new ArgumentException("Начало периода должно предшествовать его концу.", nameof(filter));

        var path = PathFor(date);
        if (!IsPrivateFilePresent(path))
        {
            if (offset != 0)
                throw new ArgumentOutOfRangeException(nameof(offset));
            return new([], null, false);
        }

        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var length = input.Length;
        if (offset > length)
            throw new ArgumentOutOfRangeException(nameof(offset));
        if (offset != 0)
        {
            input.Position = offset - 1;
            if (input.ReadByte() != '\n')
                throw new ArgumentOutOfRangeException(nameof(offset), "Смещение должно указывать на начало строки.");
        }

        var entries = new List<ConnectionJournalEntry>(limit);
        var observedIp = CanonicalIp(filter.ObservedIp);
        Span<byte> line = stackalloc byte[MaximumLineBytes];
        // Читаем только длину файла на момент открытия. Следующая страница продолжит
        // с границы строки, даже если за отведённый объём не найдено совпадений.
        while (input.Position < length && input.Position - offset < MaximumScanBytes && entries.Count < limit)
        {
            var used = 0;
            int value;
            do
            {
                if (input.Position >= length || (value = input.ReadByte()) < 0)
                    return new(entries, null, true);
                if (value == '\n')
                    break;
                if (used == line.Length - 1)
                    throw new InvalidDataException("Строка журнала превышает допустимый размер.");
                line[used++] = (byte)value;
            } while (true);

            ConnectionJournalEntry entry;
            try
            {
                entry = JsonSerializer.Deserialize<ConnectionJournalEntry>(line[..used], Json) ??
                    throw new JsonException();
            }
            catch (JsonException)
            {
                // Исходное содержимое повреждённой записи не попадает в исключение.
                throw new InvalidDataException("В файле журнала найдена недопустимая запись.");
            }

            if ((observedIp is null || observedIp == entry.DirectIp || observedIp == entry.ForwardedIp) &&
                (filter.PeerNameOrAddress is not { } match ||
                    entry.Peer?.Name?.Contains(match, StringComparison.OrdinalIgnoreCase) == true ||
                    entry.Peer?.Address?.Contains(match, StringComparison.OrdinalIgnoreCase) == true) &&
                (filter.Fingerprint is null || string.Equals(filter.Fingerprint, entry.Peer?.Fingerprint, StringComparison.OrdinalIgnoreCase)) &&
                (filter.Outcome is null || filter.Outcome == entry.Outcome) &&
                (filter.FromUtc is null || entry.OccurredAtUtc >= filter.FromUtc) &&
                (filter.BeforeUtc is null || entry.OccurredAtUtc < filter.BeforeUtc))
                entries.Add(entry);
        }

        return new(entries, input.Position < length ? input.Position : null, false);
    }

    private string PathFor(DateOnly date) =>
        Path.Combine(_directory, $"connections-{date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}.jsonl");

    private static FileStream OpenForWrite(string path, FileShare share)
    {
        if (IsPrivateFilePresent(path))
            return new FileStream(path, FileMode.Open, FileAccess.ReadWrite, share);

        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = share };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = PrivateFile;
        return new FileStream(path, options);
    }

    private static bool IsPrivateFilePresent(string path)
    {
        try
        {
            var flags = File.GetAttributes(path);
            if ((flags & (FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device)) != 0 ||
                !OperatingSystem.IsWindows() && File.GetUnixFileMode(path) != PrivateFile)
                throw new InvalidOperationException("Журнал требует обычный файл без ссылок и с правами 0600 на Unix.");
            return true;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
    }

    private static string? CanonicalIp(IPAddress? address) => address is null ? null :
        (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();

    private static bool IsNodeAddress(string address) => address.Length is > 0 and <= 260 &&
        !address.Any(character => char.IsWhiteSpace(character) || char.IsControl(character) || character is '\\' or '/' or '@' or '?' or '#' or '%') &&
        (IPAddress.TryParse(address, out _) ||
            Uri.TryCreate("https://" + address, UriKind.Absolute, out var uri) &&
            uri.HostNameType is UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6);
}
