using BlockPost;

if (args.Length != 2)
    throw new ArgumentException("Укажите абсолютные пути библиотеки SQLite и каталога прогона.");
var library = args[0];
var root = args[1];
var database = Path.Combine(root, "exchange.sqlite");
var install = Guid.NewGuid();
var expiration = DateTimeOffset.UtcNow.AddMinutes(1).ToUnixTimeSeconds();

Expect<FileNotFoundException>(() => BlacklistStore.OpenExistingExternal(database, library));
Require(!File.Exists(database), "Проверка создала отсутствующую базу.");
var store = BlacklistStore.OpenExternal(database, library).OpenReplayStore(install, initialize: true);
Require(store.TryReserve("key", "first", expiration), "Не удалось зарезервировать запрос.");
Require(!store.TryReserve("key", "first", expiration), "Повтор принят.");
var reopened = BlacklistStore.OpenExistingExternal(database, library).OpenReplayStore(install);
Require(!reopened.TryReserve("key", "first", expiration), "Повтор принят после открытия базы.");
Require(reopened.TryReserve("other-key", "first", expiration), "Идентификаторы разных ключей не разделены.");
var concurrent = await Task.WhenAll(Enumerable.Range(0, 8)
    .Select(_ => Task.Run(() => reopened.TryReserve("key", "parallel", expiration))));
Require(concurrent.Count(value => value) == 1, "Гонка резерва приняла несколько одинаковых запросов.");
Expect<InvalidDataException>(() => BlacklistStore.OpenExistingExternal(database, library).OpenReplayStore(Guid.NewGuid()));

var replacement = Path.Combine(root, "foreign.sqlite");
BlacklistStore.OpenExternal(replacement, library).OpenReplayStore(Guid.NewGuid(), initialize: true);
File.Move(database, database + ".original");
File.Move(replacement, database);
Expect<InvalidDataException>(() => reopened.TryReserve("key", "foreign", expiration));
File.Move(database, database + ".foreign");
Expect<Exception>(() => reopened.TryReserve("key", "missing", expiration));
Require(!File.Exists(database), "Проверка автоматически создала новую базу.");
Console.WriteLine("PASS: initial reserve, duplicate, reopen, signer separation, parallel reserve, foreign install, replacement, lost database.");

static void Require(bool condition, string message)
{
    if (!condition)
        throw new InvalidOperationException(message);
}

static void Expect<T>(Action action) where T : Exception
{
    try { action(); }
    catch (T) { return; }
    throw new InvalidOperationException("Операция должна завершиться отказом.");
}
