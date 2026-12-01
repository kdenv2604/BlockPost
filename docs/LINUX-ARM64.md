# BlockPost Gateway на Linux ARM64

Для Linux на процессоре ARM64 скачайте архив выпуска, имя которого заканчивается на `-linux-arm64.tar.gz`, и соответствующий файл `.sha256`. Команда `uname -m` на таком сервере выводит `aarch64`.

1. Установите [ASP.NET Core Runtime 10 для Linux ARM64](https://dotnet.microsoft.com/download/dotnet/10.0) и SQLite 3.37 или новее с поддержкой мьютексов. Команда `dotnet --list-runtimes` должна показать `Microsoft.AspNetCore.App 10.0.x`.
2. В каталоге с архивом и файлом контрольной суммы выполните `sha256sum -c *-linux-arm64.tar.gz.sha256`. Распакуйте архив после успешной проверки.
3. Установите Gateway по [общей инструкции для Linux](DEPLOY.md). В `sqliteLibrary` укажите абсолютный путь к локальной библиотеке SQLite. На Ubuntu путь можно узнать командой `ldconfig -p | grep libsqlite3.so.0`.
4. Для QUIC задайте `quicHelper` в настройках прямого входа. При установке в `/opt/blockpost-gateway` путь будет `/opt/blockpost-gateway/quic/linux-arm64/BlockPost.Quic`. Если Gateway использует QUIC только для исходящих подключений, укажите такой же путь в `BLOCKPOST_QUIC_HELPER`. Для входящего QUIC разрешите настроенный UDP-порт для партнёров.
5. Проверьте запуск службы и открытие туннеля по выбранному транспорту. Команда `gateway direction status` из общей инструкции показывает состояние входящих и исходящих подключений.
