using System.Security.Cryptography;
using System.Text;

namespace BlockPost;

internal static class BlacklistKeys
{
    public const int MaximumImportBytes = 256 * 1024;
    public const int MaximumImportLines = 4096;

    private const string FingerprintPrefix = "SHA256:";
#if BLOCKPOST_GATEWAY_ONLY
    private const string InvalidKey = "Ожидается отпечаток SHA256 из 64 шестнадцатеричных цифр.";
#else
    private const string P256Oid = "1.2.840.10045.3.1.7";
    private const int MaximumBase64Characters = 512;
    private const string InvalidKey = "Ожидается отпечаток SHA256 из 64 шестнадцатеричных цифр или открытый ключ P-256 в формате DER SPKI Base64.";
#endif
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static string Normalize(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        value = value.Trim();
        var hex = value.StartsWith(FingerprintPrefix, StringComparison.OrdinalIgnoreCase)
            ? value[FingerprintPrefix.Length..]
            : value;
        if (hex.Length == 64 && hex.All(Uri.IsHexDigit))
            return FingerprintPrefix + hex.ToUpperInvariant();

#if BLOCKPOST_GATEWAY_ONLY
        throw new FormatException(InvalidKey);
#else
        if (value.Length is 0 or > MaximumBase64Characters)
            throw new FormatException(InvalidKey);

        Span<byte> decoded = stackalloc byte[MaximumBase64Characters / 4 * 3];
        if (!Convert.TryFromBase64String(value, decoded, out var decodedLength))
            throw new FormatException(InvalidKey);

        var der = decoded[..decodedLength];
        // Канонический Base64 исключает пробелы, альтернативное кодирование
        // и случайную вставку нескольких частей ключа в одну строку.
        if (!string.Equals(Convert.ToBase64String(der), value, StringComparison.Ordinal))
            throw new FormatException(InvalidKey);

        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(der, out var bytesRead);
            if (bytesRead != der.Length ||
                key.ExportParameters(includePrivateParameters: false).Curve.Oid.Value != P256Oid ||
                !der.SequenceEqual(key.ExportSubjectPublicKeyInfo()))
                throw new FormatException(InvalidKey);

            return FromVerifiedSpki(der);
        }
        catch (Exception error) when (error is CryptographicException or NotSupportedException)
        {
            throw new FormatException(InvalidKey, error);
        }
#endif
    }

    internal static string FromVerifiedSpki(ReadOnlySpan<byte> spki) =>
        FingerprintPrefix + Convert.ToHexString(SHA256.HashData(spki));

    public static async Task<string[]> ReadImportAsync(Stream stream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        using var content = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            // Читаем не больше лимита плюс один байт, в том числе из потока без Length.
            var available = MaximumImportBytes - (int)content.Length + 1;
            var count = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, available)), cancellationToken);
            if (count == 0)
                break;
            if (content.Length + count > MaximumImportBytes)
                throw new FormatException("Размер файла превышает 256 КиБ.");
            content.Write(buffer, 0, count);
        }

        return ParseImport(content.GetBuffer().AsSpan(0, (int)content.Length), cancellationToken);
    }

    private static string[] ParseImport(ReadOnlySpan<byte> bytes, CancellationToken cancellationToken)
    {
        if (bytes.StartsWith("\uFEFF"u8))
            bytes = bytes[3..];

        var unique = new HashSet<string>(StringComparer.Ordinal);
        var result = new List<string>();
        for (var lineNumber = 1; !bytes.IsEmpty; lineNumber++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (lineNumber > MaximumImportLines)
                throw new FormatException($"Строка {lineNumber}: в файле допускается не более {MaximumImportLines} строк.");

            var delimiter = bytes.IndexOfAny((byte)'\r', (byte)'\n');
            var lineBytes = delimiter < 0 ? bytes : bytes[..delimiter];
            string line;
            try
            {
                // Кодировка проверяется по строкам, чтобы сообщение об ошибке
                // указывало точное место и импорт можно было исправить целиком.
                line = StrictUtf8.GetString(lineBytes);
            }
            catch (DecoderFallbackException error)
            {
                throw new FormatException($"Строка {lineNumber}: недопустимая последовательность UTF-8.", error);
            }

            if (!string.IsNullOrWhiteSpace(line))
            {
                string normalized;
                try { normalized = Normalize(line); }
                catch (FormatException error)
                {
                    throw new FormatException($"Строка {lineNumber}: {error.Message}", error);
                }

                if (unique.Add(normalized))
                    result.Add(normalized);
            }

            if (delimiter < 0)
                break;
            var delimiterLength = bytes[delimiter] == (byte)'\r' &&
                delimiter + 1 < bytes.Length && bytes[delimiter + 1] == (byte)'\n' ? 2 : 1;
            bytes = bytes[(delimiter + delimiterLength)..];
        }

        return result.ToArray();
    }
}
