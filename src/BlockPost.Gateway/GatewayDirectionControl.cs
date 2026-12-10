using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

internal sealed class GatewayDirectionControl : IDisposable
{
    private const string ControlPath = "/control/v1/directions";
    private const string PeerControlPath = "/control/v1/peers/";
    private const int MaximumStateBytes = 1024;
    private const UnixFileMode OwnerOnlyDirectory =
        UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
    private const UnixFileMode OwnerOnlyFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private static readonly JsonSerializerOptions StateJson = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    private readonly object _gate = new();
    private readonly string _statePath;
    private CancellationTokenSource? _incoming;
    private CancellationTokenSource? _outgoing;
    private bool _disposed;

    private sealed record DirectionState(bool Incoming, bool Outgoing);
    private sealed record DirectionCommand(bool? Enabled);
    private sealed record MinimumSerialCommand(ulong Serial);

    public GatewayDirectionControl(string stateDirectory)
    {
        if (!Path.IsPathFullyQualified(stateDirectory))
            throw new ArgumentException("The Gateway state directory must be absolute.", nameof(stateDirectory));
        var directory = new DirectoryInfo(stateDirectory);
        if ((directory.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
            throw new InvalidDataException("The Gateway direction state needs a physical directory.");
        if (!OperatingSystem.IsWindows() &&
            (File.GetUnixFileMode(directory.FullName) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            throw new InvalidDataException("The Gateway state directory must not allow writes by other users.");
        _statePath = Path.Combine(directory.FullName, "directions.json");

        var saved = Load();
        _incoming = saved.Incoming ? new CancellationTokenSource() : null;
        _outgoing = saved.Outgoing ? new CancellationTokenSource() : null;
    }

    public CancellationTokenSource? EnterIncoming(CancellationToken request) => Enter(incoming: true, request);

    public CancellationTokenSource? EnterOutgoing(CancellationToken request) => Enter(incoming: false, request);

    public static string SocketPath(string mainSocket)
    {
        if (!Path.IsPathFullyQualified(mainSocket) || Path.EndsInDirectorySeparator(mainSocket))
            throw new ArgumentException("The Gateway exchange socket path must be absolute.", nameof(mainSocket));
        return Path.Combine(Path.GetDirectoryName(Path.GetFullPath(mainSocket))!, "direction-control", "gateway.sock");
    }

    public WebApplication BuildHost(string path, GatewayPeerPolicy peers)
    {
        if (!Path.IsPathFullyQualified(path) || Path.EndsInDirectorySeparator(path))
            throw new ArgumentException("The Gateway direction control socket path must be absolute.", nameof(path));
        path = Path.GetFullPath(path);
        if (!OperatingSystem.IsWindows())
        {
            var directory = Directory.CreateDirectory(Path.GetDirectoryName(path)!, OwnerOnlyDirectory);
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0 || File.GetUnixFileMode(directory.FullName) != OwnerOnlyDirectory)
                throw new InvalidDataException("The Gateway direction control socket requires an owner-only physical directory.");
        }

        var builder = GatewayControlHost.CreateBuilder(path);
        builder.Logging.ClearProviders();
        var app = builder.Build();
        app.MapGet(ControlPath, (HttpContext context) =>
        {
            context.Response.Headers.CacheControl = "no-store";
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return Results.Json(Snapshot());
            }
        });
        app.MapPut(ControlPath + "/{direction}", async (string direction, DirectionCommand change, HttpContext context) =>
        {
            if (direction is not ("incoming" or "outgoing") || change.Enabled is not { } enabled)
                return Results.BadRequest();
            context.Response.Headers.CacheControl = "no-store";
            return Results.Json(await SetAsync(direction == "incoming", enabled));
        });
        app.MapPut(PeerControlPath + "{fingerprint}/revoke", async (string fingerprint) =>
            Results.Json(new { Closed = await peers.RevokeAndCancelAsync(fingerprint) }));
        app.MapPut(PeerControlPath + "{fingerprint}/min-serial", async (string fingerprint, MinimumSerialCommand change) =>
            Results.Json(new { Closed = await peers.RaiseMinimumSerialAndCancelAsync(fingerprint, change.Serial) }));
        return app;
    }

    public static async Task<string> RequestPeerActionAsync(string path, string fingerprint, ulong? serial)
    {
        string peerPath = PeerControlPath + Uri.EscapeDataString(fingerprint);
        using var client = GatewayControlHost.CreateClient(path);
        using var response = serial is { } minimum
            ? await client.PutAsJsonAsync(peerPath + "/min-serial", new MinimumSerialCommand(minimum))
            : await client.PutAsync(peerPath + "/revoke", null);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync();
    }

    public static async Task<string> RequestAsync(string path, string direction, string? action)
    {
        if (!Path.IsPathFullyQualified(path) || Path.EndsInDirectorySeparator(path))
            throw new ArgumentException("The Gateway direction control socket path must be absolute.", nameof(path));
        bool status = direction == "status" && action is null;
        if (!status && (direction is not ("incoming" or "outgoing") || action is not ("on" or "off")))
            throw new ArgumentException("Use status, incoming on|off, or outgoing on|off.");

        using var client = GatewayControlHost.CreateClient(path);
        using var response = status ? await client.GetAsync(ControlPath) :
            await client.PutAsJsonAsync(ControlPath + "/" + direction, new DirectionCommand(action == "on"));
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsStringAsync();
    }

    private CancellationTokenSource? Enter(bool incoming, CancellationToken request)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var generation = incoming ? _incoming : _outgoing;
            return generation is null ? null : CancellationTokenSource.CreateLinkedTokenSource(request, generation.Token);
        }
    }

    private async Task<DirectionState> SetAsync(bool incoming, bool enabled)
    {
        CancellationTokenSource? previous;
        Task cancellation;
        DirectionState next;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            previous = incoming ? _incoming : _outgoing;
            var current = Snapshot();
            if ((previous is not null) == enabled)
                return current;

            next = incoming ? current with { Incoming = enabled } : current with { Outgoing = enabled };
            var generation = enabled ? new CancellationTokenSource() : null;
            try { Save(next); }
            catch
            {
                generation?.Dispose();
                throw;
            }

            // Commit the flag before making it effective. Admission and cancellation share
            // this lock so a concurrent on cannot attach a tunnel to the retired generation.
            if (incoming)
                _incoming = generation;
            else
                _outgoing = generation;
            cancellation = previous?.CancelAsync() ?? Task.CompletedTask;
        }
        using (previous)
            await cancellation;
        return next;
    }

    private DirectionState Snapshot() => new(_incoming is not null, _outgoing is not null);

    private DirectionState Load()
    {
        try
        {
            RequireStateFile();
            using var input = new FileStream(_statePath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            Span<byte> data = stackalloc byte[MaximumStateBytes + 1];
            int length = input.ReadAtLeast(data, data.Length, false);
            if (length is <= 0 or > MaximumStateBytes)
                throw new InvalidDataException("Invalid Gateway direction state size.");
            return JsonSerializer.Deserialize<DirectionState>(data[..length], StateJson) ??
                throw new InvalidDataException("Invalid Gateway direction state.");
        }
        catch (FileNotFoundException)
        {
            // An installation before direction control accepted both directions.
            return new(true, true);
        }
        catch (JsonException error)
        {
            throw new InvalidDataException("Invalid Gateway direction state.", error);
        }
    }

    private void Save(DirectionState state)
    {
        try { RequireStateFile(); }
        catch (FileNotFoundException) { }
        string temporary = _statePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = OwnerOnlyFile;

        bool created = false;
        try
        {
            using (var output = new FileStream(temporary, options))
            {
                created = true;
                JsonSerializer.Serialize(output, state, StateJson);
                output.Flush(flushToDisk: true);
            }
            File.Move(temporary, _statePath, overwrite: true);
            created = false;
        }
        finally
        {
            if (created)
            {
                try { File.Delete(temporary); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    private void RequireStateFile()
    {
        var info = new FileInfo(_statePath);
        if (info.LinkTarget is not null ||
            (File.GetAttributes(_statePath) & (FileAttributes.ReparsePoint | FileAttributes.Directory | FileAttributes.Device)) != 0)
            throw new InvalidDataException("The Gateway direction state must be a physical file.");
        if (!OperatingSystem.IsWindows() && File.GetUnixFileMode(_statePath) != OwnerOnlyFile)
            throw new InvalidDataException("The Gateway direction state must have mode 0600.");
    }

    public void Dispose()
    {
        CancellationTokenSource? incoming;
        CancellationTokenSource? outgoing;
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            incoming = _incoming;
            outgoing = _outgoing;
            _incoming = _outgoing = null;
        }
        try
        {
            using (incoming)
                incoming?.Cancel();
        }
        finally
        {
            using (outgoing)
                outgoing?.Cancel();
        }
    }
}
