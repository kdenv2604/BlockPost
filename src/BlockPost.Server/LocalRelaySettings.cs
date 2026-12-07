using System.Net;
using System.Net.Sockets;
using BlockPost.Exchange;

internal sealed record LocalRelaySettings(string SocketPath, string[] AllowedSources,
    LocalRelayPeer[] Peers, LocalRelayRoute[] Routes, bool AllowHttpOnTestStand = false,
    LocalRelaySelfRoute[]? SelfRoutes = null)
{
    public static LocalRelaySettings Load(string path) =>
        LoadConfig<LocalRelaySettings>(path, "BLOCKPOST_LOCAL_RELAY_CONFIG");

    internal static T LoadConfig<T>(string path, string setting)
    {
        if (!Path.IsPathFullyQualified(path))
            throw new ArgumentException($"{setting} должен быть абсолютным путём.");
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        if ((File.GetAttributes(path) & excluded) != 0)
            throw new InvalidDataException("Для настроек локального входа нужен обычный файл.");
        using var input = File.OpenRead(path);
        var content = new byte[32769];
        int length = input.ReadAtLeast(content, content.Length, false);
        if (length is 0 or > 32768)
            throw new InvalidDataException("Недопустимый размер настроек локального входа.");
        return CompactJose.Deserialize<T>(content.AsSpan(0, length));
    }

    public void RequireSeparateSocket(string adminSocket, string? exchangeSocket)
    {
        if (!Path.IsPathFullyQualified(SocketPath) || Path.EndsInDirectorySeparator(SocketPath))
            throw new InvalidDataException("Укажите абсолютный путь к сокету локального входа.");
        string directory = Path.GetDirectoryName(Path.GetFullPath(SocketPath))!;
        if (SharesMount(directory, adminSocket) || exchangeSocket is not null && SharesMount(directory, exchangeSocket))
            throw new InvalidDataException("Локальный вход требует отдельного каталога Unix-сокета.");
    }

    public static IPNetwork ParseSource(string source)
    {
        if (source is null)
            throw new InvalidDataException("Укажите IP-адрес или сеть CIDR для локального входа.");
        int slash = source.IndexOf('/');
        string addressText = slash < 0 ? source : source[..slash];
        if (addressText.IndexOfAny(['%', '[', ']']) >= 0 || !IPAddress.TryParse(addressText, out var address) ||
            address.IsIPv4MappedToIPv6 ||
            address.AddressFamily == AddressFamily.InterNetwork && address.ToString() != addressText)
            throw new InvalidDataException("Укажите IP-адрес или сеть CIDR для локального входа.");
        if (slash < 0)
            return new IPNetwork(address, address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
        if (!IPNetwork.TryParse(source, out var network) || network.PrefixLength == 0)
            throw new InvalidDataException("Укажите локальную сеть CIDR с ненулевой длиной префикса.");
        return network;
    }

    internal static bool SharesMount(string directory, string socket)
    {
        string other = Path.GetDirectoryName(Path.GetFullPath(socket))!;
        return IsSameOrChild(directory, other) || IsSameOrChild(other, directory);
    }

    private static bool IsSameOrChild(string path, string parent)
    {
        string relative = Path.GetRelativePath(parent, path);
        return !Path.IsPathRooted(relative) && relative != ".." &&
            !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal);
    }
}

internal sealed record LocalRelayPeer(string Name, string Endpoint, string SigningSpki, string EncryptionSpki,
    bool AllowHttp = false, bool Ipv4Only = false, int? GatewayConnectPort = null);
internal sealed record LocalRelayRoute(string Peer, string Origin);
internal sealed record LocalRelaySelfRoute(string Endpoint, string Origin);
