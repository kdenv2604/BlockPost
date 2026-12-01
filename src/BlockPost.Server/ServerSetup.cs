using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BlockPost.Administration;
using BlockPost.Audit;
using BlockPost.Installation;
using BlockPost.Security;

internal sealed class ServerSetup(string cardDirectory, string dataDirectory, string credentialKeyPath,
    string journalDirectory) : ITunnelHost
{
    private const string AccountsDirectoryName = "administrators";
    private const string KeysFileName = "exchange-keys.bpkeys";
    private const int MaximumInputLength = 1024;

    public static string Version { get; } = typeof(ServerSetup).Assembly
        .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;

    public InstallationGate Gate { get; } = new(cardDirectory, dataDirectory);

    public AdminCredentialStore Accounts(string directory, Guid installationId) =>
        new(Path.Combine(directory, AccountsDirectoryName), credentialKeyPath, installationId);

    public AdminCredentialStore Accounts(Guid installationId) => Accounts(dataDirectory, installationId);

    public AdminDirectory AdminDirectory(Guid installationId) =>
        new(Path.Combine(dataDirectory, AccountsDirectoryName), credentialKeyPath, installationId);

    public ServerExchangeKeyStore Keys(string directory) => new(Path.Combine(directory, KeysFileName));

    public ServerExchangeKeyStore Keys() => Keys(dataDirectory);

    IExchangeKeyStore ITunnelHost.Keys() => Keys();

    public DailyConnectionJournal OpenJournal() => OpenJournal(Settings().Load());

    public NodeSettingsStore Settings() => new(dataDirectory);

    public DailyConnectionJournal OpenJournal(NodeSettings settings) =>
        new(journalDirectory, JournalTimeZone.Resolve(settings.JournalTimeZone));

    public void ValidateReadyState(string directory, Guid installationId)
    {
        if (!Accounts(directory, installationId).HasValidAccounts())
            throw new InvalidDataException("Требуется учётная запись администратора.");
        using var keys = Keys(directory).Load();
        OpenJournal(new NodeSettingsStore(directory).Load());
    }

    public bool InitializeFromConsole(Action<string, Guid> validateInstalledState)
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected)
            throw new InvalidOperationException("Для первичной настройки нужна интерактивная консоль VM.");

        if (ReadSetting("Настроить BlockPost? (+ да, - отмена) ") != "+")
            throw new InvalidOperationException("Первичная настройка отменена.");

        var startup = Gate.GetStartupStatus(validateInstalledState);
        if (startup.Mode == InstallationStartupMode.Ready)
        {
            Console.WriteLine("BlockPost уже настроен.");
            return false;
        }
        if (startup.Mode == InstallationStartupMode.RecoveryRequired)
            throw new InvalidOperationException($"Требуется восстановление установки BlockPost ({startup.Failure}). Проверьте тома и файлы узла.");

        Guid id;
        try { id = ReserveOrResume(); }
        catch (InstallationStateException error) when (error.Code == InstallationFailure.SetupIncomplete)
        {
            // Том уже отмечен готовым. Осталось завершить прерванное обновление карточки.
            return true;
        }
        var directory = Path.Combine(dataDirectory, AccountsDirectoryName);
        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(directory);
        else
            Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        var accounts = Accounts(id);
        // Два оператора не должны одновременно создавать первую учётку и настраивать один узел.
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var operation = new FileStream(Path.Combine(directory, ".first-admin.lock"), options);

        if (accounts.HasValidAccounts())
            Console.WriteLine("Первый администратор уже создан.");
        else
            CreateAdministrator(accounts);

        AdminDirectory(id).EnsureMigrated();

        ConfigureNodeFromConsole();
        return ConfigureKeysFromConsole();
    }

    public static bool ConfirmExchangeActivation()
    {
        var answer = ReadSetting("Включить защищённый обмен? (+ да, - отложить) ");
        if (answer == "+")
            return true;
        if (answer != "-")
            throw new InvalidOperationException("Включение обмена не подтверждено. Повторите команду init.");
        Console.WriteLine("Защищённый обмен отложен.");
        return false;
    }

    private void CreateAdministrator(AdminCredentialStore accounts)
    {
        if (!Path.Exists(credentialKeyPath))
            AdminCredentialStore.CreateEncryptionKey(credentialKeyPath);

        string login = ReadSetting("Логин: ");
        Span<char> password = stackalloc char[MaximumInputLength];
        Span<char> confirmation = stackalloc char[MaximumInputLength];
        try
        {
            int length = ReadConsoleLine("Пароль: ", password, echo: false);
            int confirmationLength = ReadConsoleLine("Повторите пароль: ", confirmation, echo: false);
            if (!password[..length].SequenceEqual(confirmation[..confirmationLength]))
                throw new InvalidOperationException("Пароли не совпали. Повторите команду init.");
            accounts.Create(login, password[..length]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(password));
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(confirmation));
        }
        Console.WriteLine("Администратор создан.");
    }

    private void ConfigureNodeFromConsole()
    {
        var store = Settings();
        NodeSettings settings;
        try { settings = store.Load(); }
        catch (FileNotFoundException)
        {
            settings = new NodeSettings(
                ReadSetting("Имя узла: "),
                ReadSetting("Домен или IP с портом: "),
                ReadSetting("Часовой пояс журнала (+3, +4, -5 или UTC): "));
            OpenJournal(settings);
            store.Save(settings);
            Console.WriteLine("Настройки узла сохранены.");
            return;
        }
        OpenJournal(settings);
        Console.WriteLine("Настройки узла уже сохранены.");
    }

    private bool ConfigureKeysFromConsole()
    {
        var store = Keys();
        ServerExchangeKeys keys;
        try { keys = store.Load(); }
        catch (FileNotFoundException)
        {
            var confirmation = ReadSetting("Создать ключи узла? (+ да, - отложить) ");
            if (confirmation == "-")
            {
                Console.WriteLine("Создание ключей отложено.");
                return false;
            }
            if (confirmation != "+")
                throw new InvalidOperationException("Создание ключей не подтверждено. Повторите команду init.");
            keys = store.CreateOrLoad();
        }

        using (keys)
        {
            Console.WriteLine($"Ключ подписи {keys.SigningFingerprint}");
            Console.WriteLine($"Ключ шифрования {keys.EncryptionFingerprint}");
        }
        Console.WriteLine("Данные узла и ключи сохранены.");
        return true;
    }

    private static string ReadSetting(string prompt)
    {
        if (OperatingSystem.IsWindows())
        {
            Console.Write(prompt);
            return Console.ReadLine() ?? throw new InvalidOperationException("Ввод прерван. Повторите команду init.");
        }

        Span<char> input = stackalloc char[MaximumInputLength];
        int length = ReadConsoleLine(prompt, input, echo: true);
        return new string(input[..length]);
    }

    private Guid ReserveOrResume()
    {
        try { return Gate.PrepareNew(); }
        catch (InstallationStateException error) when (error.Code == InstallationFailure.HostRecordAlreadyExists)
        {
            return Gate.ResumeSetup();
        }
    }

    private static int ReadConsoleLine(string prompt, Span<char> output, bool echo)
    {
        Console.Write(prompt);
        int length = 0;
        for (;;)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter || key.KeyChar is '\r' or '\n')
            {
                Console.WriteLine();
                return length;
            }
            if (key.KeyChar is '\u0004' or '\u001a')
                throw new InvalidOperationException("Ввод прерван. Повторите команду init.");
            // Консоли передают Backspace либо как BS, либо как DEL. Стираем на экране
            // сами, так как в минимальном образе может не быть описания терминала.
            if (key.Key == ConsoleKey.Backspace || key.KeyChar is '\b' or '\u007f')
            {
                if (length > 0)
                {
                    int removed = length >= 2 && char.IsSurrogatePair(output[length - 2], output[length - 1]) ? 2 : 1;
                    length -= removed;
                    output.Slice(length, removed).Clear();
                    if (echo)
                        Console.Write("\b \b");
                }
                continue;
            }
            if (char.IsControl(key.KeyChar))
                continue;
            if (length == output.Length)
                throw new InvalidOperationException("Введено слишком много символов. Повторите команду init.");
            output[length++] = key.KeyChar;
            if (echo)
                Console.Write(key.KeyChar);
        }
    }
}
