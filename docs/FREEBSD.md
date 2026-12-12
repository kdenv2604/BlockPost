# BlockPost Quantum-Safe Gateway на FreeBSD

Выполните `uname -m` и скачайте архив выпуска для своей архитектуры. Каждый архив содержит нативный помощник Gateway.

| `uname -m` | Архив | Нативный помощник в архиве |
|---|---|---|
| `amd64` | `*-freebsd-x64.tar.gz` | `app/quic/freebsd-x64/BlockPost.Quic` |
| `arm64` | `*-freebsd-arm64.tar.gz` | `app/quic/freebsd-arm64/BlockPost.Quic` |
| `i386` | `*-freebsd-i386.tar.gz` | `app/quic/freebsd-i386/BlockPost.Quic` |

## Установить среду выполнения

Архив Gateway использует установленную на сервере среду выполнения. Подберите нативный порт .NET 10.0.16 или новее для вашей архитектуры и выпуска FreeBSD. Ранние runtime содержат известные уязвимости и приложением не принимаются. Установите библиотеки и данные ICU, а также SQLite 3.54.1 или новее с поддержкой мьютексов. [Порт .NET для FreeBSD](https://freebsdfoundation.org/project/net-dotnet-port/) · [`lang/dotnet` в дереве портов FreeBSD](https://cgit.freebsd.org/ports/tree/lang/dotnet)

Проверьте среды командой `dotnet --list-runtimes` из того же `dotnet`, которым будет запускаться служба. В выводе должны быть обе записи `Microsoft.NETCore.App 10.0.16` и `Microsoft.AspNetCore.App 10.0.16` (или новее).

Для первой установки готового BlockPost 4.0.0 возьмите закреплённую копию репозитория по ссылке ниже и из её корня выполните от root `sh install-freebsd.sh 4.0.0`. Он проверяет две подписи манифеста выпуска и SHA-384 архива, устанавливает комплектную SQLite 3.55.0 и проверяет SHA-256 скачиваемых рантаймов. [Установка из архива выпуска](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/366ddc1f9d1f34e24192d36b39a933f5b31a4312/docs/FREEBSD.md) · [.NET и ASP.NET Core 10.0.16](https://github.com/kdenv2604/runtime/releases/tag/freebsd-v10.0.16)

Установщики для x64 и ARM64 загружают пакеты .NET и ASP.NET Core 10.0.16 с суффиксом `-r2`.

На FreeBSD ARM64 оставляйте системный размер TCP-буфера отправки. На стенде FreeBSD 15.1 ARM64 с системным `SO_SNDBUF` 49 032 байта loopback-тест передал по 1 МиБ в обе стороны с обоими EOF за 18 мс. С принудительным буфером 4 КиБ тот же обмен занял 61,985 с. Оба замера относятся к loopback этого стенда. Минимальный рабочий буфер не измерялся.

## Установить файлы и задать маршруты

Проверьте SHA-256 архива командой `sha256` и сравните результат с файлом `.sha256` выпуска. Распакуйте архив. Пример использует `/usr/local/libexec/blockpost-gateway` для приложения, `/usr/local/etc/blockpost-gateway` для настроек и `/var/db/blockpost-gateway` для ключей и состояния. Дальнейшие команды установки выполняются от `root`.

```sh
pw groupadd blockpost
pw useradd blockpost -g blockpost -d /nonexistent -s /usr/sbin/nologin
install -d -m 0755 /usr/local/libexec/blockpost-gateway
cp -R app/. /usr/local/libexec/blockpost-gateway/
install -d -m 0750 -o root -g blockpost /usr/local/etc/blockpost-gateway
install -d -m 0700 -o blockpost -g blockpost /var/db/blockpost-gateway
install -d -m 0750 -o blockpost -g blockpost /var/run/blockpost-gateway
```

Скопируйте примеры `exchange.json`, `trust.json`, `direct.json` и `outbound.json` из `deploy/gateway`, уберите `.example` и подставьте свои пути. `exchange.json` должен указывать на `/var/run/blockpost-gateway/tunnel.sock`, путь `/var/db/blockpost-gateway/exchange.sqlite` и физический файл библиотеки SQLite. Для получения пути выполните `realpath /usr/local/lib/libsqlite3.so.0`. Выберите порт сервиса, который слушает локально. В `trust.json` добавьте доверенных партнёров или сохраните `[]`, если будете знакомить шлюзы в режиме обучения. Перед запуском сделайте `trust.json` доступным только учётной записи службы `blockpost`, с правами `0400` или `0600`.

Для 64 одновременных входящих туннелей задайте `"maximumConcurrentTunnels": 64` в `/usr/local/etc/blockpost-gateway/exchange.json` и перезапустите службу `rc.d`, которая запускает Gateway. [Лимиты и проверка нагрузки](DEPLOY.md#gateway-capacity)

Нативный помощник нужен для QUIC, WSS, TLS/TCP и внутреннего TLS. Gateway находит его в каталоге `quic` внутри приложения по архитектуре процесса. Для нестандартного каталога задайте абсолютный путь в `quicHelper` или `BLOCKPOST_QUIC_HELPER`. Например, на FreeBSD x64 это `/usr/local/libexec/blockpost-gateway/quic/freebsd-x64/BlockPost.Quic`. Сохраните режим `0755`.

Для всех внешних входов укажите PEM-цепочку с ключами и подписями ML‑DSA‑87, а также закрытый ключ сервера с режимом `0400` или `0600`, доступный владельцу службы. `wssAddress` задаёт HTTPS-порт фирменной страницы 403 и WSS. `tcpAddress` задаёт отдельный TCP-порт, `quicAddress` — UDP-порт. Для непривилегированной службы подходят, например, TCP и UDP 9443 и прямой TCP 8444. При публикации на 443 перенаправляйте трафик на уровне TCP и UDP, оставляя TLS на Gateway.

## Инициализировать и запустить

При новой установке создайте ключ хранилища. При обновлении используйте существующий файл ключа.

```sh
umask 077
key=/usr/local/etc/blockpost-gateway/vault.key
if [ ! -e "$key" ]; then
  openssl rand -out "$key" 32
  chown blockpost:blockpost "$key"
  chmod 0400 "$key"
fi
```

Для первого запуска определите функцию `gateway`. При необходимости замените путь `/usr/local/bin/dotnet` на путь нативной среды. Если прямые входы или CONNECT не нужны, уберите соответствующие переменные. Для `direction` и `learning` используйте ту же функцию.

```sh
gateway() {
  sudo -u blockpost /bin/sh -c 'umask 007; cd /usr/local/libexec/blockpost-gateway && exec "$@"' gateway /usr/bin/env \
    BLOCKPOST_EXCHANGE_CONFIG=/usr/local/etc/blockpost-gateway/exchange.json \
    BLOCKPOST_DIRECT_CONFIG=/usr/local/etc/blockpost-gateway/direct.json \
    BLOCKPOST_OUTBOUND_CONFIG=/usr/local/etc/blockpost-gateway/outbound.json \
    BLOCKPOST_VAULT_DB=/var/db/blockpost-gateway/keys.sqlite \
    BLOCKPOST_VAULT_SCOPE=blockpost-gateway-v1 \
    BLOCKPOST_VAULT_KEY_FILE=/usr/local/etc/blockpost-gateway/vault.key \
    /usr/local/bin/dotnet /usr/local/libexec/blockpost-gateway/BlockPost.Gateway.dll "$@"
}
gateway init
gateway serve
```

Для этих команд нужен `sudo` либо доступный аналог для запуска от имени `blockpost`. Для автоматического запуска передайте эти же параметры локальной службе `rc.d`. Запускайте Gateway из каталога приложения `/usr/local/libexec/blockpost-gateway`. В FreeBSD ASP.NET отслеживает файлы в рабочем каталоге, и запуск из корня большого дерева может исчерпать общий лимит файловых дескрипторов. Каталог `/var/run/blockpost-gateway` создавайте перед запуском. Состояние остаётся в `/var/db/blockpost-gateway`.

## Проверить обмен

Выполните `gateway direction status`, затем проверьте CONNECT с разрешённым назначением и HTTPS-ответ `403` на порту WSS с клиента, который поддерживает TLS 1.3, группу `SecP384r1MLKEM1024`, сертификаты ML‑DSA‑87 и доверяет цепочке. В полном профиле Gateway для установления ключа комбинируются ML‑KEM‑1024 и эфемерный P‑384 ECDHE, а аутентификация узла требует ML‑DSA‑87 и отдельное сеансовое доказательство ECDSA P‑384. При `gateway direction incoming off` действующий входящий туннель должен сразу закрыться. Исходящее направление продолжит работать. Для знакомства откройте окна с IP или CIDR партнёров, затем сверьте и подтвердите отпечатки по общей инструкции. При переходе с прежнего профиля переиздайте транспортные сертификаты и выполните `gateway init pq` до запуска службы. [Проверка HTTPS](DEPLOY.md#gateway-probe) · [Обучение и CONNECT](DEPLOY.md#gateway-learning) · [Переход с прежнего профиля](DEPLOY.md#gateway-migration)
