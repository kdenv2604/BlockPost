using BlockPost.Audit;
using BlockPost.Installation;
using BlockPost.Security;

internal sealed class GatewayState
{
    private const UnixFileMode PrivateDirectory =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private readonly string _cardDirectory;
    private readonly string _dataDirectory;
    private readonly string _journalDirectory;
    private readonly GatewayPqIdentityStore _incomingKeys;
    private readonly GatewayPqIdentityStore _outgoingKeys;

    public GatewayState(string stateDirectory, GatewayPqIdentityStore incomingKeys, GatewayPqIdentityStore outgoingKeys)
    {
        ArgumentNullException.ThrowIfNull(incomingKeys);
        ArgumentNullException.ThrowIfNull(outgoingKeys);
        if (incomingKeys.Direction != "incoming")
            throw new ArgumentException("Требуется хранилище входящих ключей Gateway.", nameof(incomingKeys));
        if (outgoingKeys.Direction != "outgoing")
            throw new ArgumentException("Требуется хранилище исходящих ключей Gateway.", nameof(outgoingKeys));

        _cardDirectory = Path.Combine(stateDirectory, "card");
        _dataDirectory = Path.Combine(stateDirectory, "data");
        _journalDirectory = Path.Combine(stateDirectory, "journal");
        _incomingKeys = incomingKeys;
        _outgoingKeys = outgoingKeys;
        Gate = new(_cardDirectory, _dataDirectory);
    }

    public InstallationGate Gate { get; }
    public DailyConnectionJournal OpenJournal() => new(_journalDirectory, TimeZoneInfo.Utc);

    public void ValidateReadyState(string directory, Guid installationId)
    {
        using var incomingKeys = _incomingKeys.Load();
        using var outgoingKeys = _outgoingKeys.Load();
        _ = OpenJournal();
    }

    public FileStream LockProvisioning()
    {
        CreatePrivateDirectory(_cardDirectory);
        CreatePrivateDirectory(_dataDirectory);
        CreatePrivateDirectory(_journalDirectory);

        // Hold one lock across key publication, replay database initialization and marking the installation ready.
        var options = new FileStreamOptions
        {
            Mode = FileMode.OpenOrCreate,
            Access = FileAccess.Write,
            Share = FileShare.None
        };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

        return new FileStream(Path.Combine(_journalDirectory, ".provision.lock"), options);
    }

    private static void CreatePrivateDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(path);
        else
            Directory.CreateDirectory(path, PrivateDirectory);
    }
}
