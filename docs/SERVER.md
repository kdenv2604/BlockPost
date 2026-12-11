# Первый запуск BlockPost Server

`BlockPost.Server` предоставляет локальную админку и дополнительные режимы обмена. Для одного статического маршрута по WSS используйте [Gateway](DEPLOY.md). Gateway хранит закрытые ключи в зашифрованной SQLite. Полный Server хранит комплект обмена `exchange-keys.bpkeys` в отдельном каталоге со строгими правами Unix.

Нужны .NET и ASP.NET Core Runtime 10.0.16 или новее под Unix. Более ранние исправления не принимаются из-за известных уязвимостей. При настройке защищённого обмена нужна SQLite 3.54.1 или новее с поддержкой мьютексов. Скачайте и распакуйте архив **BlockPost Server**, запустите команды из корня архива под отдельной непривилегированной системной учётной записью. Каталог состояния задайте абсолютным физическим путём вне каталога приложения, доступным только этой учётной записи.

```sh
umask 077
state="$HOME/.local/state/blockpost-server"
mkdir -p "$state"
chmod 700 "$state"
export BLOCKPOST_CARD_DIR="$state/card"
export BLOCKPOST_DATA_DIR="$state/data"
export BLOCKPOST_CREDENTIAL_KEY_FILE="$state/admin-credential.key"
export BLOCKPOST_JOURNAL_DIR="$state/journal"
mkdir -p "$BLOCKPOST_JOURNAL_DIR"
export BLOCKPOST_ADMIN_SOCKET="$state/admin.sock"
export BLOCKPOST_ADMIN_LOGIN_LIMIT=10
export BLOCKPOST_ADMIN_SESSION_MINUTES=30
export BLOCKPOST_ADMIN_PORT=18458

dotnet ./app/BlockPost.Server.dll --version
dotnet ./app/BlockPost.Server.dll init
dotnet ./app/BlockPost.Server.dll serve
```

При первом `init` мастер предложит создать администратора, настройки узла и комплект ключей обмена. Повторный запуск мастера продолжит незавершённую настройку. `serve` в приведённой конфигурации поднимает локальный административный Unix-сокет. Для ручной проверки выполните из другого терминала под той же учётной записью:

```sh
curl -i --unix-socket "$HOME/.local/state/blockpost-server/admin.sock" http://127.0.0.1:18458/admin
```

Для доступа из браузера используйте локальный обратный прокси с привязкой к `127.0.0.1:18458` и сохранением заголовка `Host`. Публичный вход и админка должны использовать отдельные сокеты.

Чтобы активировать защищённый обмен, задайте `BLOCKPOST_EXCHANGE_CONFIG` с абсолютным путём к настройкам обмена, заполните реестр доверенных узлов и повторите `init` с подтверждением активации. Если путь к библиотеке SQLite ведёт на символьную ссылку, получите фактический путь через `readlink -f`. В этой версии обучение при первой активации выключено. Чтобы открыть окно знакомства, укажите длительность в минутах в локальной админке. На время обучения ограничьте вход проверенными узлами.
