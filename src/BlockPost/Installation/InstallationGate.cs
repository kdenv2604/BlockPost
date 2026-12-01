using System.Text.Json;
using System.Text.Json.Serialization;

namespace BlockPost.Installation;

public enum InstallationFailure
{
    InvalidLayout,
    MissingHostRecord,
    HostRecordAlreadyExists,
    InvalidHostRecord,
    StorageNotEmpty,
    MissingDataRecord,
    InvalidDataRecord,
    StorageMismatch,
    SetupIncomplete,
    AlreadyReady,
    StateValidationFailed,
    OperationBusy,
    StorageAccessFailed
}

public sealed class InstallationStateException(InstallationFailure code, string message)
    : InvalidOperationException(message)
{
    public InstallationFailure Code { get; } = code;
}

public enum InstallationStartupMode
{
    RecoveryRequired,
    SetupRequired,
    SetupInProgress,
    Ready
}

public sealed record InstallationStartupStatus(InstallationStartupMode Mode, InstallationFailure? Failure = null);

/// <summary>Связывает карточку хоста и хранилище одной установки BlockPost.</summary>
/// <remarks>Каталоги предоставляются доверенным управлением хоста. Операции настройки
/// вызываются только после проверки полномочий и подтверждения оператором.</remarks>
public sealed class InstallationGate
{
    public const string HostRecordFileName = "installation.json";
    public const string DataRecordFileName = "installation-state.json";

    private const string LockFileName = "installation.lock";
    private const int RecordVersion = 1;
    private const int MaxRecordBytes = 8192;
    private static readonly StringComparison PathComparison = OperatingSystem.IsWindows()
        ? StringComparison.OrdinalIgnoreCase
        : StringComparison.Ordinal;
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        AllowDuplicateProperties = false,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 4,
        Converters = { new PhaseConverter() }
    };

    private readonly string _hostDirectory;
    private readonly string _dataDirectory;
    private readonly string _hostRecordPath;
    private readonly string _dataRecordPath;

    private enum Phase
    {
        Reserved,
        Configuring,
        Ready
    }

    private sealed record HostRecord(int Version, Guid InstallationId, string DataDirectory, Phase Phase);
    private sealed record DataRecord(int Version, Guid InstallationId, Phase Phase);

    private sealed class PhaseConverter : JsonConverter<Phase>
    {
        public override Phase Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            if (reader.TokenType != JsonTokenType.String)
                throw new JsonException();
            return reader.GetString() switch
            {
                nameof(Phase.Reserved) => Phase.Reserved,
                nameof(Phase.Configuring) => Phase.Configuring,
                nameof(Phase.Ready) => Phase.Ready,
                _ => throw new JsonException()
            };
        }

        public override void Write(Utf8JsonWriter writer, Phase value, JsonSerializerOptions options) =>
            writer.WriteStringValue(value switch
            {
                // Installation state files keep these names across obfuscated builds.
                Phase.Reserved => nameof(Phase.Reserved),
                Phase.Configuring => nameof(Phase.Configuring),
                Phase.Ready => nameof(Phase.Ready),
                _ => throw new JsonException()
            });
    }

    public InstallationGate(string hostDirectory, string dataDirectory)
    {
        _hostDirectory = NormalizeDirectory(hostDirectory);
        _dataDirectory = NormalizeDirectory(dataDirectory);
        if (ContainsPath(_hostDirectory, _dataDirectory) || ContainsPath(_dataDirectory, _hostDirectory))
            throw new InstallationStateException(InstallationFailure.InvalidLayout,
                "Карточка хоста и данные установки должны находиться в отдельных каталогах.");

        _hostRecordPath = Path.Combine(_hostDirectory, HostRecordFileName);
        _dataRecordPath = Path.Combine(_dataDirectory, DataRecordFileName);
    }

    /// <summary>Резервирует новую установку после подтверждения доверенным оператором хоста.</summary>
    public Guid PrepareNew()
    {
        using var operation = LockHostOperation();
        if (ReadHostRecord(required: false) is not null)
            throw new InstallationStateException(InstallationFailure.HostRecordAlreadyExists,
                "Карточка установки уже существует. Используйте продолжение настройки или восстановление.");
        RequireEmptyDataDirectory();

        var host = new HostRecord(RecordVersion, Guid.NewGuid(), _dataDirectory, Phase.Reserved);
        WriteRecord(_hostRecordPath, host, overwrite: false);
        return CompleteReservation(host);
    }

    /// <summary>Возобновляет прерванную первичную настройку на хосте.</summary>
    public Guid ResumeSetup()
    {
        using var operation = LockHostOperation();
        var host = ReadHostForSetup();
        if (host.Phase == Phase.Reserved)
            return CompleteReservation(host);

        if (ReadMatchingDataRecord(host).Phase == Phase.Ready)
            throw new InstallationStateException(InstallationFailure.SetupIncomplete,
                "Том уже подготовлен. Повторите проверку и завершите настройку без повторной генерации ключей.");
        return host.InstallationId;
    }

    /// <summary>Завершает подтверждённую настройку после проверки прикладного состояния.</summary>
    /// <param name="validateState">Проверка существующего прикладного комплекта без записи.</param>
    public Guid CompleteSetup(Action<string> validateState)
    {
        ArgumentNullException.ThrowIfNull(validateState);
        return CompleteSetup((directory, _) => validateState(directory));
    }

    /// <summary>Завершает настройку, передавая валидатору проверенный идентификатор установки.</summary>
    public Guid CompleteSetup(Action<string, Guid> validateState) => CompleteSetup(validateState, null);

    /// <summary>Завершает настройку с прикладной операцией непосредственно перед записью готовности.</summary>
    /// <param name="validateState">Проверка существующего прикладного комплекта без записи.</param>
    /// <param name="beforeReady">Операция под блокировкой настройки. При восстановлении может вызываться повторно.</param>
    public Guid CompleteSetup(Action<string, Guid> validateState, Action<Guid>? beforeReady)
    {
        ArgumentNullException.ThrowIfNull(validateState);
        using var operation = LockHostOperation();
        var host = ReadHostForSetup();
        RequirePhase(host.Phase, Phase.Configuring);
        var data = ReadMatchingDataRecord(host);
        ValidateApplicationState(host.InstallationId, validateState);

        // Карточку переводим в Ready последней. При сбое после записи тома
        // оператор может повторить проверку и завершить настройку.
        if (data.Phase != Phase.Ready)
            WriteRecord(_dataRecordPath, data with { Phase = Phase.Ready }, overwrite: true);
        beforeReady?.Invoke(host.InstallationId);
        WriteRecord(_hostRecordPath, host with { Phase = Phase.Ready }, overwrite: true);
        return host.InstallationId;
    }

    /// <summary>Определяет, какой режим может показать внутренний интерфейс. Данные только читаются.</summary>
    /// <remarks>Результат не выдаёт полномочий на настройку. Перед включением обмена требуется OpenExisting.</remarks>
    public InstallationStartupStatus GetStartupStatus(Action<string> validateState)
    {
        ArgumentNullException.ThrowIfNull(validateState);
        return GetStartupStatus((directory, _) => validateState(directory));
    }

    /// <summary>Определяет режим и передаёт валидатору проверенный идентификатор готовой установки.</summary>
    public InstallationStartupStatus GetStartupStatus(Action<string, Guid> validateState)
    {
        ArgumentNullException.ThrowIfNull(validateState);
        try
        {
            RequirePhysicalDirectory(_hostDirectory);
            var host = ReadHostRecord(required: false);
            RequirePhysicalDirectory(_dataDirectory);

            if (host is null)
            {
                // Пустой том позволяет показать первичную настройку. Создать установку
                // можно только отдельной операцией после подтверждения на хосте.
                RequireEmptyDataDirectory();
                return new(InstallationStartupMode.SetupRequired);
            }

            if (host.Phase == Phase.Ready)
            {
                ValidateReadyStorage(host, validateState);
                return new(InstallationStartupMode.Ready);
            }

            if (host.Phase == Phase.Reserved)
                CheckReservationStorage(host);
            else
                ReadMatchingDataRecord(host);

            return new(InstallationStartupMode.SetupInProgress);
        }
        catch (InstallationStateException exception)
        {
            return new(InstallationStartupMode.RecoveryRequired, exception.Code);
        }
    }

    /// <summary>Возвращает идентификатор установки, которую оператор разрешил настраивать.</summary>
    /// <remarks>Чтение без записи. Сам идентификатор не подтверждает полномочия администратора.</remarks>
    public Guid GetConfiguringInstallationId()
    {
        RequirePhysicalDirectory(_hostDirectory);
        RequirePhysicalDirectory(_dataDirectory);
        var host = ReadHostRecord(required: true)!;
        RequirePhase(host.Phase, Phase.Configuring);
        var data = ReadMatchingDataRecord(host);
        RequirePhase(data.Phase, Phase.Configuring);
        return host.InstallationId;
    }

    /// <summary>Проверяет существующую установку перед включением обмена. Проверка прикладных данных также выполняется без записи.</summary>
    public Guid OpenExisting(Action<string> validateState)
    {
        ArgumentNullException.ThrowIfNull(validateState);
        return OpenExisting((directory, _) => validateState(directory));
    }

    /// <summary>Проверяет готовую установку с учётом её идентификатора.</summary>
    public Guid OpenExisting(Action<string, Guid> validateState)
    {
        ArgumentNullException.ThrowIfNull(validateState);
        RequirePhysicalDirectory(_hostDirectory);
        var host = ReadHostRecord(required: true)!;
        RequirePhase(host.Phase, Phase.Ready);
        RequirePhysicalDirectory(_dataDirectory);
        ValidateReadyStorage(host, validateState);
        return host.InstallationId;
    }

    private void ValidateReadyStorage(HostRecord host, Action<string, Guid> validateState)
    {
        // Путь тома внутри контейнера может отличаться от пути на хосте.
        // Связь карточки с содержимым тома проверяется по идентификатору.
        var data = ReadMatchingDataRecord(host);
        RequirePhase(data.Phase, Phase.Ready);
        ValidateApplicationState(host.InstallationId, validateState);
    }

    private HostRecord ReadHostForSetup()
    {
        var host = ReadHostRecord(required: true)!;
        if (!string.Equals(host.DataDirectory, _dataDirectory, PathComparison))
            throw new InstallationStateException(InstallationFailure.StorageMismatch,
                "Путь каталога для настройки отличается от пути в карточке установки.");
        if (host.Phase == Phase.Ready)
            throw new InstallationStateException(InstallationFailure.AlreadyReady,
                "Установка уже настроена.");
        return host;
    }

    private Guid CompleteReservation(HostRecord host)
    {
        if (CheckReservationStorage(host) is null)
        {
            WriteRecord(_dataRecordPath, new DataRecord(RecordVersion, host.InstallationId, Phase.Configuring),
                overwrite: false);
            CheckReservationStorage(host, required: true);
        }

        WriteRecord(_hostRecordPath, host with { Phase = Phase.Configuring }, overwrite: true);
        return host.InstallationId;
    }

    private DataRecord? CheckReservationStorage(HostRecord host, bool required = false)
    {
        var data = ReadDataRecord(required);
        if (data is null)
        {
            // В Reserved мастер ещё не мог записать администратора или ключи.
            RequireEmptyDataDirectory();
            return null;
        }

        RequireMatchingInstallation(host, data);
        RequirePhase(data.Phase, Phase.Configuring);
        if (HasUnexpectedDataEntries(_dataRecordPath))
            throw new InstallationStateException(InstallationFailure.StorageNotEmpty,
                "На этапе резервирования том должен содержать только черновой маркер.");

        return data;
    }

    private HostRecord? ReadHostRecord(bool required)
    {
        var host = ReadRecord<HostRecord>(_hostRecordPath, required,
            InstallationFailure.MissingHostRecord, InstallationFailure.InvalidHostRecord, "Карточка установки");
        if (host is not null && (host.Version != RecordVersion || host.InstallationId == Guid.Empty ||
            !Path.IsPathFullyQualified(host.DataDirectory)))
            throw new InstallationStateException(InstallationFailure.InvalidHostRecord,
                "Карточка установки содержит неверные обязательные поля.");
        return host;
    }

    private DataRecord? ReadDataRecord(bool required)
    {
        var data = ReadRecord<DataRecord>(_dataRecordPath, required,
            InstallationFailure.MissingDataRecord, InstallationFailure.InvalidDataRecord, "Маркер тома");
        if (data is not null && (data.Version != RecordVersion || data.InstallationId == Guid.Empty ||
            data.Phase is not (Phase.Configuring or Phase.Ready)))
            throw new InstallationStateException(InstallationFailure.InvalidDataRecord,
                "Маркер тома содержит неверные обязательные поля.");
        return data;
    }

    private DataRecord ReadMatchingDataRecord(HostRecord host)
    {
        var data = ReadDataRecord(required: true)!;
        RequireMatchingInstallation(host, data);
        return data;
    }

    private static void RequireMatchingInstallation(HostRecord host, DataRecord data)
    {
        if (host.InstallationId != data.InstallationId)
            throw new InstallationStateException(InstallationFailure.StorageMismatch,
                "Том принадлежит другой установке BlockPost.");
    }

    private static void RequirePhase(Phase actual, Phase expected)
    {
        if (actual != expected)
            throw new InstallationStateException(InstallationFailure.SetupIncomplete,
                "Состояние установки требует завершения настройки или восстановления.");
    }

    private void ValidateApplicationState(Guid installationId, Action<string, Guid> validateState)
    {
        try
        {
            validateState(_dataDirectory, installationId);
        }
        catch (Exception e) when (e is not (OperationCanceledException or OutOfMemoryException))
        {
            // Проверяющий код работает с ключами и учётными данными. Его текст
            // исключения не предназначен для диагностики установки.
            throw new InstallationStateException(InstallationFailure.StateValidationFailed,
                "Проверка базы администраторов, ключей или другого обязательного состояния завершилась ошибкой.");
        }
    }

    private FileStream LockHostOperation()
    {
        RequirePhysicalDirectory(_hostDirectory);
        RequirePhysicalDirectory(_dataDirectory);
        string path = Path.Combine(_hostDirectory, LockFileName);
        RequireRegularFileOrMissing(path, InstallationFailure.InvalidLayout, "Файл блокировки");
        try
        {
            return OpenPrivateFile(path, FileMode.OpenOrCreate);
        }
        catch (IOException e) when ((e.HResult & 0xffff) is 11 or 32 or 33 or 35)
        {
            throw new InstallationStateException(InstallationFailure.OperationBusy,
                "Другая операция настройки уже выполняется.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new InstallationStateException(InstallationFailure.StorageAccessFailed,
                "Не удалось открыть блокировку установки.");
        }
    }

    private void RequireEmptyDataDirectory()
    {
        if (HasUnexpectedDataEntries(null))
            throw new InstallationStateException(InstallationFailure.StorageNotEmpty,
                "Для первичной настройки требуется пустой каталог данных.");
    }

    private bool HasUnexpectedDataEntries(string? allowedEntry)
    {
        try
        {
            return Directory.EnumerateFileSystemEntries(_dataDirectory)
                .Any(entry => !string.Equals(entry, allowedEntry, PathComparison));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new InstallationStateException(InstallationFailure.StorageAccessFailed,
                "Не удалось прочитать содержимое каталога данных.");
        }
    }

    private static T? ReadRecord<T>(string path, bool required, InstallationFailure missing,
        InstallationFailure invalid, string name) where T : class
    {
        if (!RequireRegularFileOrMissing(path, invalid, name))
        {
            if (required)
                throw new InstallationStateException(missing, $"{name} отсутствует.");
            return null;
        }

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            Span<byte> buffer = stackalloc byte[MaxRecordBytes + 1];
            int size = stream.ReadAtLeast(buffer, buffer.Length, false);
            if (size == 0 || size > MaxRecordBytes)
                throw new InstallationStateException(invalid, $"{name} имеет недопустимый размер.");
            return JsonSerializer.Deserialize<T>(buffer[..size], Json)
                ?? throw new InstallationStateException(invalid, $"{name} не содержит записи.");
        }
        catch (JsonException)
        {
            throw new InstallationStateException(invalid, $"{name} имеет неверный формат.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new InstallationStateException(InstallationFailure.StorageAccessFailed,
                $"Не удалось прочитать файл «{name}».");
        }
    }

    private static void WriteRecord<T>(string path, T record, bool overwrite)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(record, Json);
        if (bytes.Length > MaxRecordBytes)
            throw new InstallationStateException(InstallationFailure.InvalidLayout,
                "Сведения об установке превышают допустимый размер записи.");

        string stagePath = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        bool created = false;
        try
        {
            using (var stream = OpenPrivateFile(stagePath, FileMode.CreateNew))
            {
                created = true;
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }

            // Временный файл лежит в том же каталоге, чтобы заменить запись
            // одним переименованием, без промежуточного усечённого JSON.
            File.Move(stagePath, path, overwrite);
            created = false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new InstallationStateException(InstallationFailure.StorageAccessFailed,
                "Не удалось сохранить состояние установки.");
        }
        finally
        {
            if (created)
            {
                try { File.Delete(stagePath); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    // Исходная ошибка важнее ошибки удаления собственного временного файла.
                }
            }
        }
    }

    private static FileStream OpenPrivateFile(string path, FileMode mode)
    {
        var options = new FileStreamOptions { Mode = mode, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return new FileStream(path, options);
    }

    private static bool RequireRegularFileOrMissing(string path, InstallationFailure invalid, string name)
    {
        try
        {
            if ((File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                throw new InstallationStateException(invalid, $"{name} должен быть обычным файлом.");
            return true;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new InstallationStateException(InstallationFailure.StorageAccessFailed,
                $"Не удалось проверить файл «{name}».");
        }
    }

    private static void RequirePhysicalDirectory(string path)
    {
        try
        {
            for (DirectoryInfo? directory = new(path); directory is not null; directory = directory.Parent)
            {
                var attributes = File.GetAttributes(directory.FullName);
                if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                    throw new InstallationStateException(InstallationFailure.InvalidLayout,
                        "Каталоги установки должны быть физическими, без символьных ссылок.");
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new InstallationStateException(InstallationFailure.StorageAccessFailed,
                "Каталог установки отсутствует или недоступен.");
        }
    }

    private static string NormalizeDirectory(string path)
    {
        try
        {
            if (!Path.IsPathFullyQualified(path))
                throw new InstallationStateException(InstallationFailure.InvalidLayout,
                    "Для каталогов установки требуются абсолютные пути.");
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        }
        catch (ArgumentException)
        {
            throw new InstallationStateException(InstallationFailure.InvalidLayout,
                "Указан неверный путь каталога установки.");
        }
    }

    private static bool ContainsPath(string directory, string path) =>
        string.Equals(directory, path, PathComparison) ||
        path.StartsWith(Path.EndsInDirectorySeparator(directory) ? directory : directory + Path.DirectorySeparatorChar,
            PathComparison);
}
