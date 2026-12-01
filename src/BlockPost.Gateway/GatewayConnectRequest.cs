using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

internal static class GatewayConnectRequest
{
    private const int MaximumHeaderBytes = 4096;
    private const int MaximumDnsNameLength = 253;
    private const int MaximumHostLength = MaximumDnsNameLength + 1;
    private const int MaximumPortDigits = 5;

    public static async Task<string?> ReadAuthorityAsync(Stream stream, CancellationToken token)
    {
        // После заголовков поток принадлежит туннелю. Чтение по байту оставляет в нём
        // даже полезную нагрузку, переданную вместе с завершающим CRLF запроса.
        var buffer = new byte[MaximumHeaderBytes];
        for (int length = 1; length <= buffer.Length; length++)
        {
            if (await stream.ReadAsync(buffer.AsMemory(length - 1, 1), token) == 0)
                return length == 1 ? null : throw new InvalidDataException("Незавершённый запрос CONNECT.");
            if (length >= 4 && buffer.AsSpan(length - 4, 4).SequenceEqual("\r\n\r\n"u8))
                return ParseAuthority(buffer.AsSpan(0, length - 4));
        }

        throw new InvalidDataException("Заголовки CONNECT превышают допустимый размер.");
    }

    public static bool TryNormalizeAuthority(string value, out string authority)
    {
        authority = string.Empty;
        if (string.IsNullOrEmpty(value) || value.Length > MaximumHostLength + 1 + MaximumPortDigits)
            return false;

        int separator = value.LastIndexOf(':');
        if (separator <= 0 || !TryNormalizeHost(value[..separator], out string host))
            return false;

        ReadOnlySpan<char> port = value.AsSpan(separator + 1);
        if (port.Length is < 1 or > MaximumPortDigits)
            return false;
        foreach (char character in port)
        {
            if (!char.IsAsciiDigit(character))
                return false;
        }

        if (!int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out int number) || number is < 1 or > 65535)
            return false;
        authority = FormattableString.Invariant($"{host}:{number}");
        return true;
    }

    private static string ParseAuthority(ReadOnlySpan<byte> header)
    {
        if (!Ascii.IsValid(header))
            throw new InvalidDataException("Запрос CONNECT должен быть в ASCII.");

        string[] lines = Encoding.ASCII.GetString(header).Split("\r\n", StringSplitOptions.None);
        string[] request = lines[0].Split(' ');
        if (request.Length != 3 || request[0] != "CONNECT" || request[2] != "HTTP/1.1" ||
            !TryNormalizeAuthority(request[1], out string authority))
            throw new InvalidDataException("Некорректная строка запроса CONNECT.");

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string line in lines.AsSpan(1))
        {
            int separator = line.IndexOf(':');
            if (separator <= 0)
                throw new InvalidDataException("Некорректный заголовок CONNECT.");
            string name = line[..separator];
            string value = line[(separator + 1)..].Trim(' ', '\t');
            if (!name.All(character => char.IsAsciiLetterOrDigit(character) || "!#$%&'*+-.^_`|~".Contains(character)) ||
                !names.Add(name) || value.Any(character => character < ' ' && character != '\t' || character == '\u007f'))
                throw new InvalidDataException("Недопустимый заголовок CONNECT.");
            // Существующие клиенты могут явно указать нулевую длину. Содержимое CONNECT запрещено.
            if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) && value != "0")
                throw new InvalidDataException("Запрос CONNECT не должен содержать тело.");
            if (name.Equals("Host", StringComparison.OrdinalIgnoreCase) && !HostMatches(value, authority))
                throw new InvalidDataException("Host не совпадает с адресом CONNECT.");
        }

        if (!names.Contains("Host"))
            throw new InvalidDataException("В запросе CONNECT отсутствует Host.");
        return authority;
    }

    private static bool HostMatches(string value, string authority)
    {
        if (TryNormalizeAuthority(value, out string headerAuthority))
            return headerAuthority == authority;

        // Порт обязателен в строке CONNECT. Host может содержать только имя или IP,
        // тогда порт остаётся тем, что указан в строке запроса.
        return TryNormalizeHost(value, out string host) &&
            authority.AsSpan(0, authority.LastIndexOf(':')).SequenceEqual(host);
    }

    private static bool TryNormalizeHost(string value, out string host)
    {
        host = string.Empty;
        if (value.Length is < 1 or > MaximumHostLength)
            return false;

        if (value[0] == '[')
        {
            if (value.Length < 3 || value[^1] != ']')
                return false;
            string literal = value[1..^1];
            if (!literal.All(character => char.IsAsciiHexDigit(character) || character is ':' or '.') ||
                !IPAddress.TryParse(literal, out IPAddress? address) || address.AddressFamily != AddressFamily.InterNetworkV6)
                return false;
            host = $"[{address}]";
            return true;
        }

        string name = value.EndsWith('.') ? value[..^1] : value;
        if (IPAddress.TryParse(name, out IPAddress? ipv4))
        {
            // Сокращения и альтернативные представления IPv4 не считаются DNS-именами.
            if (ipv4.AddressFamily != AddressFamily.InterNetwork || ipv4.ToString() != name)
                return false;
            host = name;
            return true;
        }

        if (name.Length > MaximumDnsNameLength || name.All(character => char.IsAsciiDigit(character) || character == '.') ||
            name.Split('.').Any(label => label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-' ||
                !label.All(character => char.IsAsciiLetterOrDigit(character) || character == '-')))
            return false;
        host = name.ToLowerInvariant();
        return true;
    }
}
