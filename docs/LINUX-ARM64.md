# BlockPost Gateway на Linux ARM64

Для Linux на процессоре ARM64 скачайте архив выпуска, имя которого заканчивается на `-linux-arm64.tar.gz`, и соответствующий файл `.sha256`. Команда `uname -m` на таком сервере выводит `aarch64`.

1. Установите [ASP.NET Core Runtime 10 для Linux ARM64](https://dotnet.microsoft.com/download/dotnet/10.0) и SQLite 3.37 или новее с поддержкой мьютексов. Команда `dotnet --list-runtimes` должна показать `Microsoft.AspNetCore.App 10.0.x`.
2. В каталоге с архивом и файлом контрольной суммы выполните `sha256sum -c *-linux-arm64.tar.gz.sha256`. Распакуйте архив после успешной проверки.
3. Установите Gateway по [общей инструкции для Linux](DEPLOY.md). В `sqliteLibrary` укажите абсолютный путь к локальной библиотеке SQLite. На Ubuntu путь можно узнать командой `ldconfig -p | grep libsqlite3.so.0`.
4. Gateway использует нативный `BlockPost.Quic` для QUIC, WSS, TLS/TCP и внутреннего канала. Стандартный путь `/opt/blockpost-gateway/quic/linux-arm64/BlockPost.Quic`. При нестандартном размещении укажите абсолютный путь в `BLOCKPOST_QUIC_HELPER` или `quicHelper`. Разрешите настроенные TCP- и UDP-порты для партнёров.
5. Проверьте запуск службы, фирменный ответ HTTPS 403 на `wssAddress` и открытие туннеля. Для 403 используйте клиент с поддержкой ML‑KEM‑1024 и ML‑DSA‑87 в TLS и доверием к цепочке. Команда `gateway direction status` показывает состояние обоих направлений. При переходе с прежнего профиля переиздайте транспортные сертификаты, выполните `gateway init pq` от имени службы и повторите знакомство. [Проверка HTTPS](DEPLOY.md#gateway-probe) · [Переход с прежнего профиля](DEPLOY.md#gateway-migration)
