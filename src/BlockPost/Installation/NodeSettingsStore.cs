using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BlockPost.Installation;

public sealed record NodeSettings(string Name, string Address, string JournalTimeZone);

/// <summary>Хранит настройки узла в существующем каталоге состояния.</summary>
public sealed class NodeSettingsStore
{
    private const int MaxRecordBytes = 8192;
    private const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectory = PrivateFile | UnixFileMode.UserExecute;
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 4
    };

    private readonly string _directory;
    private readonly string _path;

    public NodeSettingsStore(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (!Path.IsPathFullyQualified(directory))
            throw new ArgumentException("Укажите абсолютный путь к каталогу состояния BlockPost.", nameof(directory));

        _directory = Path.GetFullPath(directory);
        _path = Path.Combine(_directory, "node-settings.json");
    }

    public NodeSettings Load()
    {
        RequirePrivateDirectory();
        RequirePrivateFile();
        long size = new FileInfo(_path).Length;
        if (size is <= 0 or > MaxRecordBytes)
            throw new InvalidDataException("Некорректный размер файла настроек узла.");

        using var input = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        Span<byte> buffer = stackalloc byte[MaxRecordBytes + 1];
        int count = input.ReadAtLeast(buffer, buffer.Length, false);
        if (count is <= 0 or > MaxRecordBytes)
            throw new InvalidDataException("Некорректный размер файла настроек узла.");

        NodeSettings settings;
        try
        {
            settings = JsonSerializer.Deserialize<NodeSettings>(buffer[..count], Json) ??
                throw new InvalidDataException("Файл настроек узла пуст.");
        }
        catch (JsonException error)
        {
            throw new InvalidDataException("Некорректный формат файла настроек узла.", error);
        }

        Validate(settings);
        return settings;
    }

    /// <summary>Публикует начальную запись. Повтор с теми же значениями безопасен.</summary>
    public void Save(NodeSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        Validate(settings);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(settings, Json);
        if (bytes.Length > MaxRecordBytes)
            throw new InvalidDataException("Настройки узла превышают допустимый размер записи.");

        try
        {
            RequireSameSettings(Load(), settings);
            return;
        }
        catch (FileNotFoundException) { }

        string temporary = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = PrivateFile;

        bool created = false;
        try
        {
            using (var output = new FileStream(temporary, options))
            {
                created = true;
                output.Write(bytes);
                output.Flush(flushToDisk: true);
            }

            // Публикуем готовый файл целиком. Другая отправка формы не должна
            // изменить настройки между проверкой установки и фиксацией готовности.
            try
            {
                File.Move(temporary, _path, overwrite: false);
                created = false;
            }
            catch (IOException) when (Path.Exists(_path))
            {
                RequireSameSettings(Load(), settings);
            }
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

    private static void RequireSameSettings(NodeSettings existing, NodeSettings requested)
    {
        if (existing != requested)
            throw new InvalidOperationException("Начальные настройки узла уже сохранены с другими значениями.");
    }

    private static void Validate(NodeSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.Name) || settings.Name.Length > 128 || settings.Name.Any(char.IsControl))
            throw new InvalidDataException("Укажите имя узла длиной до 128 символов без управляющих символов.");

        if (!IsValidAddress(settings.Address))
            throw new InvalidDataException("Укажите доменное имя или IP узла с необязательным портом. Для IPv6 с портом нужны квадратные скобки.");

        JournalTimeZone.Resolve(settings.JournalTimeZone);
    }

    internal static bool IsValidAddress(string address) => !string.IsNullOrEmpty(address) && address.Length <= 260 &&
        !address.Any(character => char.IsWhiteSpace(character) || char.IsControl(character) ||
            character is '\\' or '/' or '@' or '?' or '#' or '%') && IsHostAddress(address);

    private static bool IsHostAddress(string address)
    {
        if (address[0] != '[' && IPAddress.TryParse(address, out _))
            return true;

        return !address.EndsWith(':') && Uri.TryCreate("https://" + address, UriKind.Absolute, out var uri) &&
            uri.HostNameType is UriHostNameType.Dns or UriHostNameType.IPv4 or UriHostNameType.IPv6 &&
            uri.Port is > 0 and <= 65535;
    }

    private void RequirePrivateDirectory()
    {
        for (DirectoryInfo? directory = new(_directory); directory is not null; directory = directory.Parent)
        {
            if ((File.GetAttributes(directory.FullName) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) !=
                FileAttributes.Directory)
                throw new InvalidDataException("Каталог состояния должен быть физическим и без символьных ссылок.");
        }

        if (!OperatingSystem.IsWindows() && File.GetUnixFileMode(_directory) != PrivateDirectory)
            throw new InvalidDataException("Каталог состояния на Unix должен иметь права 0700.");
    }

    private void RequirePrivateFile()
    {
        const FileAttributes excluded = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Device;
        if ((File.GetAttributes(_path) & excluded) != 0 ||
            !OperatingSystem.IsWindows() && File.GetUnixFileMode(_path) != PrivateFile)
            throw new InvalidDataException("Файл настроек узла должен быть обычным файлом с правами 0600 на Unix.");
    }
}
