using BlockPost.Audit;
using BlockPost.Installation;
using BlockPost.Security;

internal sealed class GatewayState : ITunnelHost
{
    private const UnixFileMode PrivateDirectory =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private readonly string _cardDirectory;
    private readonly string _dataDirectory;
    private readonly string _journalDirectory;
    private readonly IExchangeKeyStore _keys;

    public GatewayState(string stateDirectory, IExchangeKeyStore keys)
    {
        _cardDirectory = Path.Combine(stateDirectory, "card");
        _dataDirectory = Path.Combine(stateDirectory, "data");
        _journalDirectory = Path.Combine(stateDirectory, "journal");
        _keys = keys;
        Gate = new(_cardDirectory, _dataDirectory);
    }

    public InstallationGate Gate { get; }
    public IExchangeKeyStore Keys() => _keys;
    public DailyConnectionJournal OpenJournal() => new(_journalDirectory, TimeZoneInfo.Utc);

    public void ValidateReadyState(string directory, Guid installationId)
    {
        using var storedKeys = _keys.Load();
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
