using System.Security.Cryptography;
using System.Text;
using BlockPost.Exchange;

internal sealed class GatewayPeerStore(string stateDirectory)
{
    private const int Version = 1;
    private const int MaximumPinBytes = 16 * 1024;
    internal const int MaximumReportBytes = 16 * 1024 * 1024;
    private const int MaximumReportPeers = 16384;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;
    private const UnixFileMode NonOwnerAccess = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
    private const FileAttributes UnsafeFile = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;

    // Такой же каталог и формат использует обновление до Private. Они не зависят от редакции Gateway.
    private readonly string _directory = Path.Combine(Path.GetFullPath(stateDirectory), "gateway-known-peers-v1");

    private sealed record Binding(string Direction, string Endpoint, string Route);
    private sealed record Pin(int Version, Binding Binding, string SigningSpki);
    private sealed record Observation(Binding Binding, string Fingerprint);
    private sealed record FingerprintReport(int Version, string LocalFingerprint, Observation[] Peers);
    private sealed record ComparedPeer(Observation Expected, string Status);

    public string? Find(string direction, string endpoint, string route)
    {
        var binding = new Binding(direction, endpoint, route);
        ValidateBinding(binding);
        if (!DirectoryExists())
            return null;

        var pin = ReadPin(PinPath(binding));
        if (pin is not null && pin.Binding != binding)
            throw new InvalidDataException("Закреплённый ключ относится к другому маршруту.");
        return pin?.SigningSpki;
    }

    public void Remember(string direction, string endpoint, string route, string signingSpki)
    {
        var binding = new Binding(direction, endpoint, route);
        ValidateBinding(binding);
        _ = Fingerprint(signingSpki);
        if (Find(direction, endpoint, route) is { } known)
        {
            RequireSameKey(known, signingSpki);
            return;
        }

        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(_directory);
        else
            Directory.CreateDirectory(_directory, PrivateDirectory);
        _ = DirectoryExists();

        string destination = PinPath(binding);
        string temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = PrivateFile;
        byte[] bytes = CompactJose.Serialize(new Pin(Version, binding, signingSpki));
        if (bytes.Length > MaximumPinBytes)
            throw new InvalidDataException("Запись знакомства превышает допустимый размер.");

        bool created = false;
        try
        {
            using (var output = File.Open(temporary, options))
            {
                created = true;
                output.Write(bytes);
                output.Flush(flushToDisk: true);
            }

            // Два соединения могут закончить знакомство одновременно. Закрепляется только первый ключ.
            try { File.Move(temporary, destination, overwrite: false); }
            catch (IOException) when (File.Exists(destination))
            {
                known = Find(direction, endpoint, route) ?? throw new InvalidDataException("Исчез закреплённый ключ.");
                RequireSameKey(known, signingSpki);
                return;
            }
            created = false;
        }
        finally
        {
            if (created)
                File.Delete(temporary);
        }
    }

    public string Report(string localSpki)
    {
        byte[] report = CompactJose.Serialize(ReadReport(localSpki));
        if (report.Length > MaximumReportBytes)
            throw new InvalidDataException("Отчёт об отпечатках превышает допустимый размер.");
        return Encoding.UTF8.GetString(report);
    }

    public string Compare(string localSpki, string trustedReportJson)
    {
        ArgumentNullException.ThrowIfNull(trustedReportJson);
        if (trustedReportJson.Length > MaximumReportBytes || Encoding.UTF8.GetByteCount(trustedReportJson) > MaximumReportBytes)
            throw new InvalidDataException("Отчёт об отпечатках превышает допустимый размер.");

        var other = CompactJose.Deserialize<FingerprintReport>(Encoding.UTF8.GetBytes(trustedReportJson));
        if (other.Version != Version || !IsFingerprint(other.LocalFingerprint) || other.Peers.Length > MaximumReportPeers)
            throw new InvalidDataException("Недопустимый формат отчёта об отпечатках.");

        var remoteBindings = new HashSet<Binding>();
        foreach (var observation in other.Peers)
        {
            if (observation is null || observation.Binding is null || !IsFingerprint(observation.Fingerprint))
                throw new InvalidDataException("Отчёт содержит недопустимый отпечаток.");
            ValidateBinding(observation.Binding);
            if (!remoteBindings.Add(observation.Binding))
                throw new InvalidDataException("В отчёте повторяется привязка маршрута.");
        }

        var local = ReadReport(localSpki);
        if (local.LocalFingerprint == other.LocalFingerprint)
            throw new InvalidDataException("Для сверки нужен отчёт другого шлюза.");

        var reciprocal = other.Peers.Where(peer => peer.Fingerprint == local.LocalFingerprint)
            .Select(peer => (Direction: peer.Binding.Direction == "incoming" ? "outgoing" : "incoming", peer.Binding.Route))
            .ToHashSet();
        var matches = local.Peers.Select(peer =>
        {
            bool reverseSeen = reciprocal.Contains((peer.Binding.Direction, peer.Binding.Route));
            // Имена маршрутов могут повторяться у разных шлюзов. Без совпадения двух ключей
            // совпадение маршрута означает повод проверить запись, а не подтверждение личности.
            string status = (peer.Fingerprint == other.LocalFingerprint, reverseSeen) switch
            {
                (true, true) => "matched",
                (true, false) => "missing-reciprocal-observation",
                (false, true) => "possible-conflict",
                _ => "unverified"
            };
            return new ComparedPeer(peer, status);
        }).ToArray();

        // Отчёт получен от оператора отдельно. Сверка не меняет закреплённые ключи или допуски.
        return Encoding.UTF8.GetString(CompactJose.Serialize(new
        {
            Version,
            local.LocalFingerprint,
            PeerFingerprint = other.LocalFingerprint,
            Peers = matches
        }));
    }

    private FingerprintReport ReadReport(string localSpki)
    {
        string localFingerprint = Fingerprint(localSpki);
        var peers = new List<Observation>();
        if (DirectoryExists())
        {
            foreach (string file in Directory.EnumerateFiles(_directory, "*.json"))
            {
                if (peers.Count >= MaximumReportPeers)
                    throw new InvalidDataException("В списке слишком много отпечатков.");
                if (ReadPin(file) is { } pin)
                    peers.Add(new Observation(pin.Binding, Fingerprint(pin.SigningSpki)));
            }
        }
        return new FingerprintReport(Version, localFingerprint, peers
            .OrderBy(peer => peer.Binding.Direction, StringComparer.Ordinal)
            .ThenBy(peer => peer.Binding.Endpoint, StringComparer.Ordinal)
            .ThenBy(peer => peer.Binding.Route, StringComparer.Ordinal).ToArray());
    }

    private Pin? ReadPin(string file)
    {
        try
        {
            if ((File.GetAttributes(file) & UnsafeFile) != 0 ||
                !OperatingSystem.IsWindows() && (File.GetUnixFileMode(file) & NonOwnerAccess) != 0)
                throw new InvalidDataException("Закреплённый ключ должен храниться в закрытом обычном файле.");
        }
        catch (FileNotFoundException) { return null; }

        using var input = File.OpenRead(file);
        var bytes = new byte[MaximumPinBytes + 1];
        int length = input.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
        if (length is 0 or > MaximumPinBytes)
            throw new InvalidDataException("Недопустимый размер записи знакомства.");
        var pin = CompactJose.Deserialize<Pin>(bytes.AsSpan(0, length));
        if (pin.Version != Version || pin.Binding is null)
            throw new InvalidDataException("Недопустимый формат записи знакомства.");
        ValidateBinding(pin.Binding);
        if (!string.Equals(file, PinPath(pin.Binding), StringComparison.Ordinal))
            throw new InvalidDataException("Имя файла записи не соответствует маршруту.");
        _ = Fingerprint(pin.SigningSpki);
        return pin;
    }

    private bool DirectoryExists()
    {
        const FileAttributes flags = FileAttributes.Directory | FileAttributes.ReparsePoint;
        try
        {
            if ((File.GetAttributes(_directory) & flags) != FileAttributes.Directory ||
                !OperatingSystem.IsWindows() && (File.GetUnixFileMode(_directory) & NonOwnerAccess) != 0)
                throw new InvalidDataException("Каталог закреплённых ключей должен быть закрытым.");
            return true;
        }
        catch (Exception error) when (error is FileNotFoundException or DirectoryNotFoundException) { return false; }
    }

    private string PinPath(Binding binding) =>
        Path.Combine(_directory, Convert.ToHexString(SHA256.HashData(CompactJose.Serialize(binding))) + ".json");

    private static void ValidateBinding(Binding binding)
    {
        if (binding.Direction is not ("incoming" or "outgoing") ||
            binding.Endpoint is not { Length: > 0 and <= 2048 } || binding.Endpoint.Any(char.IsControl) ||
            binding.Route is not { Length: > 0 and <= 512 })
            throw new InvalidDataException("Недопустимая привязка изученного шлюза.");
        GatewaySecureTunnel.RequireRoute(binding.Route);
    }

    private static string Fingerprint(string signingSpki)
    {
        if (signingSpki is not { Length: 124 })
            throw new CryptographicException("Требуется открытый ключ ECDSA P-256.");
        byte[] bytes = Convert.FromBase64String(signingSpki);
        if (Convert.ToBase64String(bytes) != signingSpki)
            throw new CryptographicException("Открытый ключ должен быть в каноническом Base64.");
        using var key = CompactJose.ImportSignatureKey(bytes);
        return "SHA256:" + Convert.ToHexString(SHA256.HashData(bytes));
    }

    private static bool IsFingerprint(string value) =>
        value is { Length: 71 } && value.StartsWith("SHA256:", StringComparison.Ordinal) &&
        value.AsSpan(7).IndexOfAnyExcept("0123456789ABCDEF") < 0;

    private static void RequireSameKey(string known, string presented)
    {
        if (!string.Equals(known, presented, StringComparison.Ordinal))
            throw new CryptographicException("Шлюз предъявил ключ, отличный от закреплённого.");
    }
}
