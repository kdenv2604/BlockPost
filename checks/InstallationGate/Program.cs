using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using BlockPost.Installation;

internal static class Program
{
    private const int RejectedExitCode = 3;
    private static readonly (string Name, string Value)[] Payload =
    [
        ("administrator.fixture", "Тестовая запись администратора"),
        ("credentials-key.fixture", "Тестовая запись ключа учётных данных"),
        ("signing-key.fixture", "Тестовая запись ключа подписи"),
        ("recipient-key.fixture", "Тестовая запись ключа получателя"),
    ];

    private static async Task<int> Main(string[] args)
    {
        if (args is ["--child", var operation, var host, var data])
            return RunChild(operation, host, data);

        if (args.Length != 1 || !Path.IsPathFullyQualified(args[0]) || !Directory.Exists(args[0]))
        {
            Console.Error.WriteLine("Укажите существующий абсолютный каталог для результатов проверки.");
            return 2;
        }

        var runDirectory = Path.Combine(args[0], $"installation-gate-{Guid.NewGuid():N}");
        Directory.CreateDirectory(runDirectory);
        var results = new List<CheckResult>();
        await Check("Пустые каталоги открывают режим первичной настройки", "empty-start", EmptyStart);
        await Check("Явная настройка и два новых процесса с прежним состоянием", "replacement", Replacement);
        await Check("Отсутствующий, пустой и чужой том", "lost-volume", LostVolume);
        await Check("Потерянная карточка при сохранённом томе", "lost-card", LostCard);
        await Check("Повреждённая карточка и повреждённый маркер", "malformed", Malformed);
        await Check("Неполный комплект и отказ проверяющего приложения", "invalid-payload", InvalidPayload);
        await Check("Прерывание после резервирования и перед записью маркера", "reserved", Reserved);
        await Check("Прерывание между готовностью тома и карточки", "volume-ready", VolumeReady);
        await Check("Прерванная настройка с потерей маркера", "lost-draft", LostDraft);
        await Check("Запрет повторной настройки и записи в занятый каталог", "reinitialization", Reinitialization);
        await Check("Параллельные запросы создания одной установки", "concurrent", ConcurrentPrepare);

        var failures = results.Count(result => !result.Passed);
        Console.WriteLine(JsonSerializer.Serialize(new
        {
            runDirectory,
            passed = results.Count - failures,
            failed = failures,
            results,
        }, new JsonSerializerOptions { WriteIndented = true }));
        return failures == 0 ? 0 : 1;

        async Task Check(string title, string folder, Func<Fixture, Task> test)
        {
            var root = Directory.CreateDirectory(Path.Combine(runDirectory, folder)).FullName;
            var fixture = new Fixture(root);
            try
            {
                await test(fixture);
                results.Add(new CheckResult(title, true, null));
            }
            catch (Exception exception)
            {
                results.Add(new CheckResult(title, false, exception.Message));
            }
        }
    }

    private static int RunChild(string operation, string host, string data)
    {
        var validated = false;
        try
        {
            var gate = new InstallationGate(host, data);
            if (operation == "status")
            {
                var status = gate.GetStartupStatus(Validate);
                Console.WriteLine(JsonSerializer.Serialize(new ChildResult(null, null, validated, status)));
                return 0;
            }

            var id = operation switch
            {
                "prepare" => gate.PrepareNew(),
                "resume" => gate.ResumeSetup(),
                "complete" => gate.CompleteSetup(Validate),
                "open" => gate.OpenExisting(Validate),
                _ => throw new ArgumentException("Неизвестная команда проверки."),
            };
            Console.WriteLine(JsonSerializer.Serialize(new ChildResult(id, null, validated)));
            return 0;
        }
        catch (InstallationStateException exception)
        {
            Console.WriteLine(JsonSerializer.Serialize(new ChildResult(null, exception.Code, validated)));
            return RejectedExitCode;
        }

        void Validate(string directory)
        {
            validated = true;
            foreach (var (name, value) in Payload)
            {
                var path = Path.Combine(directory, name);
                if (!File.Exists(path) || File.ReadAllText(path) != value)
                    throw new InvalidDataException($"Тестовая запись {name} отсутствует или повреждена.");
            }
        }
    }

    private static async Task EmptyStart(Fixture f)
    {
        await f.StatusUnchanged(InstallationStartupMode.SetupRequired);
        await f.RejectUnchanged("open", InstallationFailure.MissingHostRecord);
        ExpectSuccess(await f.Child("prepare"), validated: false);
        await f.StatusUnchanged(InstallationStartupMode.SetupInProgress);
        await f.RejectUnchanged("open", InstallationFailure.SetupIncomplete);
    }

    private static async Task Replacement(Fixture f)
    {
        var id = await f.PrepareReady();
        await f.OpenUnchanged(id);

        // Новый путь имитирует вид того же состояния внутри заменённого контейнера.
        var mount = Directory.CreateDirectory(Path.Combine(f.Root, "container-mount")).FullName;
        foreach (var source in Directory.EnumerateFiles(f.Data))
            File.Copy(source, Path.Combine(mount, Path.GetFileName(source)));
        await f.StatusUnchanged(InstallationStartupMode.Ready, validated: true, data: mount);
        await f.OpenUnchanged(id, mount);
    }

    private static async Task LostVolume(Fixture f)
    {
        await f.PrepareReady();
        var missing = Path.Combine(f.Root, "missing-mount");
        var before = f.Snapshot();
        var lost = await f.Child("open", data: missing);
        Require(lost.Failure is InstallationFailure.InvalidLayout or
            InstallationFailure.MissingDataRecord or InstallationFailure.StorageAccessFailed,
            $"Неожиданный результат при отсутствии каталога: {lost}.");
        Require(!lost.Validated, "Отсутствующий каталог дошёл до проверки прикладных данных.");
        f.AssertUnchanged(before);
        await f.StatusUnchanged(InstallationStartupMode.RecoveryRequired,
            InstallationFailure.StorageAccessFailed, data: missing);

        var empty = Directory.CreateDirectory(Path.Combine(f.Root, "empty-mount")).FullName;
        await f.StatusUnchanged(InstallationStartupMode.RecoveryRequired,
            InstallationFailure.MissingDataRecord, data: empty);
        await f.RejectUnchanged("open", InstallationFailure.MissingDataRecord, data: empty);
        await f.RejectUnchanged("prepare", InstallationFailure.HostRecordAlreadyExists, data: empty);

        var foreign = new Fixture(Directory.CreateDirectory(Path.Combine(f.Root, "foreign")).FullName);
        await foreign.PrepareReady();
        await f.StatusUnchanged(InstallationStartupMode.RecoveryRequired,
            InstallationFailure.StorageMismatch, data: foreign.Data);
        await f.RejectUnchanged("open", InstallationFailure.StorageMismatch, data: foreign.Data);
    }

    private static async Task LostCard(Fixture f)
    {
        await f.PrepareReady();
        var emptyHost = Directory.CreateDirectory(Path.Combine(f.Root, "empty-host")).FullName;
        await f.StatusUnchanged(InstallationStartupMode.RecoveryRequired,
            InstallationFailure.StorageNotEmpty, host: emptyHost);
        await f.RejectUnchanged("open", InstallationFailure.MissingHostRecord, host: emptyHost);
        await f.RejectUnchanged("prepare", InstallationFailure.StorageNotEmpty, host: emptyHost);
    }

    private static async Task Malformed(Fixture f)
    {
        var id = await f.PrepareReady();
        var card = File.ReadAllText(f.HostRecord);
        File.WriteAllText(f.HostRecord, card.Insert(card.IndexOf('{') + 1, "\"version\":1,"));
        await f.StatusUnchanged(InstallationStartupMode.RecoveryRequired, InstallationFailure.InvalidHostRecord);
        await f.RejectUnchanged("open", InstallationFailure.InvalidHostRecord);
        await f.RejectUnchanged("prepare", InstallationFailure.InvalidHostRecord);

        File.WriteAllText(f.HostRecord, card);
        File.WriteAllText(f.DataRecord, JsonSerializer.Serialize(new
        {
            version = 2,
            installationId = id,
            phase = "Ready",
        }));
        await f.RejectUnchanged("open", InstallationFailure.InvalidDataRecord);
    }

    private static async Task InvalidPayload(Fixture f)
    {
        var id = ExpectSuccess(await f.Child("prepare"), validated: false);
        await f.RejectUnchanged("open", InstallationFailure.SetupIncomplete);
        await f.RejectUnchanged("complete", InstallationFailure.StateValidationFailed, validated: true);
        Require(ExpectSuccess(await f.Child("resume"), validated: false) == id,
            "Повтор настройки сменил идентификатор.");

        f.WritePayload();
        Require(ExpectSuccess(await f.Child("complete"), validated: true) == id,
            "Готовый комплект получил другой идентификатор.");
        File.WriteAllText(Path.Combine(f.Data, Payload[0].Name), "Повреждённая тестовая запись");
        await f.StatusUnchanged(InstallationStartupMode.RecoveryRequired,
            InstallationFailure.StateValidationFailed, validated: true);
        await f.RejectUnchanged("open", InstallationFailure.StateValidationFailed, validated: true);
    }

    private static async Task Reserved(Fixture f)
    {
        var id = Guid.NewGuid();
        // Воспроизводим устойчивое состояние между двумя записями,
        // чтобы проверка не зависела от выбора момента завершения процесса.
        f.WriteHostRecord(id, "Reserved");
        await f.StatusUnchanged(InstallationStartupMode.SetupInProgress);
        await f.RejectUnchanged("open", InstallationFailure.SetupIncomplete);
        Require(ExpectSuccess(await f.Child("resume"), validated: false) == id,
            "Возобновление резервирования сменило идентификатор.");
        f.WritePayload();
        Require(ExpectSuccess(await f.Child("complete"), validated: true) == id,
            "Завершение резервирования сменило идентификатор.");
        await f.OpenUnchanged(id);
    }

    private static async Task VolumeReady(Fixture f)
    {
        var id = await f.PrepareReady();
        // Том уже готов, а новая карточка хоста ещё не была зафиксирована.
        f.WriteHostRecord(id, "Configuring");
        await f.StatusUnchanged(InstallationStartupMode.SetupInProgress);
        await f.RejectUnchanged("open", InstallationFailure.SetupIncomplete);
        await f.RejectUnchanged("resume", InstallationFailure.SetupIncomplete);
        var volumeBefore = f.Snapshot(f.Data);
        Require(ExpectSuccess(await f.Child("complete"), validated: true) == id,
            "Завершение прерванной фиксации сменило идентификатор.");
        Require(volumeBefore.SequenceEqual(f.Snapshot(f.Data)), "Готовые записи на томе изменились.");
        await f.OpenUnchanged(id);
    }

    private static async Task LostDraft(Fixture f)
    {
        f.WriteHostRecord(Guid.NewGuid(), "Configuring");
        await f.StatusUnchanged(InstallationStartupMode.RecoveryRequired, InstallationFailure.MissingDataRecord);
        await f.RejectUnchanged("resume", InstallationFailure.MissingDataRecord);
        await f.RejectUnchanged("complete", InstallationFailure.MissingDataRecord);
    }

    private static async Task Reinitialization(Fixture f)
    {
        f.WritePayload();
        await f.RejectUnchanged("prepare", InstallationFailure.StorageNotEmpty);

        var configured = new Fixture(Directory.CreateDirectory(Path.Combine(f.Root, "configured")).FullName);
        var id = await configured.PrepareReady();
        await configured.RejectUnchanged("prepare", InstallationFailure.HostRecordAlreadyExists);
        await configured.RejectUnchanged("resume", InstallationFailure.AlreadyReady);
        await configured.OpenUnchanged(id);
    }

    private static async Task ConcurrentPrepare(Fixture f)
    {
        var attempts = await Task.WhenAll(f.Child("prepare"), f.Child("prepare"));
        Require(attempts.Count(result => result.Failure is null) == 1,
            "Резервирование прошло больше или меньше одного раза.");
        var successful = attempts.Single(result => result.Failure is null);
        Require(attempts.Single(result => result.Failure is not null).Failure
            is InstallationFailure.HostRecordAlreadyExists or InstallationFailure.OperationBusy,
            "Конкурирующая попытка завершилась неожиданным отказом.");
        var id = ExpectSuccess(successful, validated: false);
        Require(ExpectSuccess(await f.Child("resume"), validated: false) == id,
            "После гонки сохранился другой идентификатор.");
    }

    private static Guid ExpectSuccess(ChildResult result, bool validated)
    {
        Require(result.Failure is null && result.InstallationId is { } id && id != Guid.Empty &&
                result.Validated == validated,
            $"Ожидался успешный результат, получено {result}.");
        return result.InstallationId!.Value;
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
            throw new InvalidOperationException(message);
    }

    private sealed record ChildResult(Guid? InstallationId, InstallationFailure? Failure, bool Validated,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] InstallationStartupStatus? Startup = null);
    private sealed record CheckResult(string Title, bool Passed, string? Error);

    private sealed class Fixture(string root)
    {
        public string Root { get; } = root;
        public string Host { get; } = Directory.CreateDirectory(Path.Combine(root, "host")).FullName;
        public string Data { get; } = Directory.CreateDirectory(Path.Combine(root, "data")).FullName;
        public string HostRecord => Path.Combine(Host, InstallationGate.HostRecordFileName);
        public string DataRecord => Path.Combine(Data, InstallationGate.DataRecordFileName);

        public async Task<ChildResult> Child(string operation, string? host = null, string? data = null)
        {
            var executable = Environment.ProcessPath ?? throw new InvalidOperationException("Путь процесса недоступен.");
            var start = new ProcessStartInfo(executable)
            {
                WorkingDirectory = Root,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
            };
            if (Path.GetFileNameWithoutExtension(executable).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
                start.ArgumentList.Add(Assembly.GetExecutingAssembly().Location);
            foreach (var argument in new[] { "--child", operation, host ?? Host, data ?? Data })
                start.ArgumentList.Add(argument);

            using var process = Process.Start(start) ?? throw new InvalidOperationException("Дочерний процесс не запущен.");
            var output = process.StandardOutput.ReadToEndAsync();
            var errors = process.StandardError.ReadToEndAsync();
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            try
            {
                await process.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException)
            {
                if (!process.HasExited)
                    process.Kill(entireProcessTree: true);
                throw new InvalidOperationException($"Команда {operation} превысила время проверки.");
            }

            var stdout = await output;
            var stderr = await errors;
            Require(process.ExitCode is 0 or RejectedExitCode && string.IsNullOrWhiteSpace(stderr),
                $"Команда {operation} завершилась кодом {process.ExitCode}. {stderr}");
            var result = JsonSerializer.Deserialize<ChildResult>(stdout)
                ?? throw new InvalidOperationException("Дочерний процесс не вернул результат.");
            Require((process.ExitCode == 0) == (result.Failure is null),
                "Код выхода не соответствует результату дочернего процесса.");
            return result;
        }

        public async Task<Guid> PrepareReady()
        {
            var id = ExpectSuccess(await Child("prepare"), validated: false);
            WritePayload();
            Require(ExpectSuccess(await Child("complete"), validated: true) == id,
                "Завершение настройки сменило идентификатор.");
            return id;
        }

        public void WritePayload()
        {
            foreach (var (name, value) in Payload)
                File.WriteAllText(Path.Combine(Data, name), value);
        }

        public void WriteHostRecord(Guid id, string phase) =>
            File.WriteAllText(HostRecord, JsonSerializer.Serialize(new
            {
                version = 1,
                installationId = id,
                dataDirectory = Data,
                phase,
            }));

        public string[] Snapshot(string? directory = null)
        {
            var basePath = directory ?? Root;
            return Directory.EnumerateFileSystemEntries(basePath, "*", SearchOption.AllDirectories)
                .OrderBy(path => path, StringComparer.Ordinal)
                .Select(path => DescribeEntry(basePath, path))
                .ToArray();
        }

        private static string DescribeEntry(string directory, string path) =>
            Path.GetRelativePath(directory, path) + (Directory.Exists(path)
                ? "/"
                : " " + Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))));

        public void AssertUnchanged(string[] before) =>
            Require(before.SequenceEqual(Snapshot()), "Проверка изменила содержимое тестовых каталогов.");

        public async Task OpenUnchanged(Guid expectedId, string? data = null)
        {
            var before = Snapshot();
            Require(ExpectSuccess(await Child("open", data: data), validated: true) == expectedId,
                "Запуск использовал другой идентификатор установки.");
            AssertUnchanged(before);
        }

        public async Task StatusUnchanged(InstallationStartupMode mode, InstallationFailure? failure = null,
            bool validated = false, string? host = null, string? data = null)
        {
            var before = Snapshot();
            var result = await Child("status", host, data);
            var expected = new ChildResult(null, null, validated, new InstallationStartupStatus(mode, failure));
            Require(result == expected, $"Ожидалось {expected}, получено {result}.");
            AssertUnchanged(before);
        }

        public async Task RejectUnchanged(string operation, InstallationFailure failure,
            bool validated = false, string? host = null, string? data = null)
        {
            var before = Snapshot();
            var lockPath = Path.Combine(host ?? Host, "installation.lock");
            var lockExisted = Path.Exists(lockPath);
            var result = await Child(operation, host, data);
            Require(result == new ChildResult(null, failure, validated),
                $"Команда {operation}: ожидалось {failure}, получено {result}.");
            var after = Snapshot();
            // Явная операция настройки может оставить пустой файл блокировки.
            // Для штатного запуска сравниваем всё дерево без исключений.
            if (operation != "open" && !lockExisted && File.Exists(lockPath) && new FileInfo(lockPath).Length == 0)
            {
                var lockEntry = DescribeEntry(Root, lockPath);
                after = after.Where(entry => entry != lockEntry).ToArray();
            }
            Require(before.SequenceEqual(after), "Отказ изменил содержимое тестовых каталогов.");
        }
    }
}
