# Развёртывание BlockPost Gateway

Пример рассчитан на Linux с systemd и nginx. Клиент подключается по WSS к nginx, а nginx передаёт соединение в Unix-сокет Gateway. Gateway также может принимать подключения через QUIC и TLS/TCP. Все три транспорта используют единый профиль взаимного TLS 1.3 `blockpost-tls13-v2` и один реестр разрешённых локальных TCP-маршрутов. Обычный HTTPS-запрос получает страницу **BlockPost · 403 Forbidden** с темой браузера. [Установка на FreeBSD](FREEBSD.md) · [Установка на Windows Server](WINDOWS.md)

Необязательный локальный CONNECT-прокси принимает запросы только к настроенным парам хост и порт. Он пробует включённые транспорты в порядке **QUIC → WSS → TLS/TCP**. Настройка CONNECT и прямых входов описана в разделах 6 и 7.

## 1. Подготовить сервер

На сервере установите ASP.NET Core Runtime 10, SQLite 3.37 или новее с поддержкой мьютексов, nginx и systemd с `systemd-creds`. Подготовьте сертификат ECDSA с DNS-именем или IP-адресом в SAN. Для фирменного ответа HTTPS 403 с DNS-именем браузер должен доверять сертификату. Синхронизируйте часы обеих сторон по NTP, чтобы проверка срока сертификатов выполнялась корректно.

Проверьте архив нового профиля по опубликованному файлу `.sha256` и распакуйте. В корне архива должны быть каталоги `app/` и `deploy/`. Для сборки из исходников установите .NET 10 SDK и выполните `dotnet publish src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -o ./app` из корня репозитория. Для опубликованной версии 1.2.5 в её теге хранится отдельная инструкция. [Документация Gateway 1.2.5](https://github.com/kdenv2604/BlockPost/blob/v1.2.5/docs/DEPLOY.md)

Установите файлы из корня распакованного архива или репозитория.

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin blockpost-gateway
sudo install -d -m 0755 /opt/blockpost-gateway
sudo cp -R ./app/. /opt/blockpost-gateway/
sudo install -d -m 0750 -o root -g blockpost-gateway /etc/blockpost-gateway
sudo install -m 0640 -o root -g blockpost-gateway deploy/gateway/exchange.json.example /etc/blockpost-gateway/exchange.json
sudo install -m 0400 -o blockpost-gateway -g blockpost-gateway deploy/gateway/trust.json.example /etc/blockpost-gateway/trust.json
sudoedit /etc/blockpost-gateway/exchange.json /etc/blockpost-gateway/trust.json
```

- В `exchange.json` укажите абсолютный путь к файлу локальной `libsqlite3` и порт нужного сервиса. Если путь ведёт на символьную ссылку, получите фактический путь через `readlink -f`. В шаблоне используется `127.0.0.1:8443`. Сервис должен слушать только `127.0.0.1` или `::1`.
- В `trust.json` вставьте открытый ключ подписи клиента ECDSA P-256 в формате SPKI DER, закодированный как Base64. В `tcpRoutes` укажите имя маршрута из `exchange.json`. Если ключ клиента появится позже, на этапе установки используйте пустой список `[]`.
- Держите каталоги и файлы состояния отдельно от каталога приложения, чтобы обновлять бинарники без переноса ключей и базы.

## 2. Создать ключи и запустить Gateway

Команду создания ключа хранилища выполните один раз. Для существующей установки используйте её прежний ключ.

```sh
sudo install -d -m 0700 /etc/credstore.encrypted
openssl rand 32 | sudo systemd-creds encrypt --name=vault.key - /etc/credstore.encrypted/blockpost-gateway-vault
sudo chmod 0600 /etc/credstore.encrypted/blockpost-gateway-vault
sudo install -m 0644 deploy/gateway/systemd/*.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start blockpost-gateway-init.service
sudo journalctl -u blockpost-gateway-init.service -n 10 -o cat
sudo systemctl enable --now blockpost-gateway.service
```

`init` печатает открытый ключ идентификации `BLOCKPOST_SIGNING_SPKI`. Клиент может взять его из отчёта после первого знакомства или получить по доверенному каналу заранее. После инициализации управляйте Gateway через `systemctl`. Для резервной копии сохраните каталог `/var/lib/blockpost-gateway`, настройки и ключ, пригодный для расшифровки на целевом узле. Учитывайте, что зашифрованная учётная запись systemd может быть привязана к исходному хосту.

## 3. Открыть HTTPS

Дайте рабочей учётной записи nginx доступ к сокету через группу `blockpost-gateway`. В командах ниже используется `www-data`. Проверьте имя пользователя в своей конфигурации nginx.

```sh
sudo usermod -aG blockpost-gateway www-data
sudo install -d -m 0755 /etc/nginx/snippets
sudo install -m 0644 deploy/gateway/nginx/blockpost-forbidden.conf /etc/nginx/snippets/
sudo install -m 0644 deploy/gateway/nginx/blockpost-gateway.conf.example /etc/nginx/conf.d/blockpost-gateway.conf
sudoedit /etc/nginx/conf.d/blockpost-gateway.conf
sudo nginx -t
sudo systemctl restart nginx
```

В конфигурации nginx замените `gateway.example.net`, пути к сертификату и пример адреса `192.0.2.10` на адрес своего клиента. Оставьте `deny all` после разрешённых адресов. Если порт 443 разделяют несколько HTTPS-сайтов, проверяйте TLS 1.3 и для сервера по умолчанию на этом порту. Снаружи публикуйте HTTPS-порт nginx. Unix-сокет Gateway остаётся локальным.

## 4. Проверить подключение

```sh
sudo systemctl is-active blockpost-gateway.service
curl -i https://gateway.example.net/
curl -i https://gateway.example.net/blockpost/v1/tunnel
```

Оба HTTPS-запроса без WebSocket должны вернуть статус `403` и заголовок `BlockPost` в HTML. С разрешённого адреса проверьте соединение клиента на `wss://gateway.example.net/blockpost/v1/tunnel` с именем маршрута из настроек. Соседний Gateway подтверждает свой ключ ECDSA при каждом рукопожатии TLS 1.3. Закрепите ключ заранее либо выполните знакомство из раздела 5.

Проверяйте логи команды `journalctl -u blockpost-gateway.service` при сбое. Для завершения туннелей одного направления используйте команды из раздела 8.

<a id="gateway-learning"></a>

## 5. Быстро добавить доверенные серверы

При установке создаётся постоянная ECDSA-идентичность шлюза. Первый CONNECT по существующему маршруту в открытое окно закрепляет ключи на обоих концах. Отдельный вход для знакомства не нужен. При подключении по IP укажите этот IP в SAN внешнего сертификата ECDSA.

Команды запускаются с настройками и ключом хранилища службы:

```sh
gateway() {
  sudo systemd-run --wait --collect --pipe \
    -p User=blockpost-gateway -p Group=blockpost-gateway -p UMask=0077 \
    -p LoadCredentialEncrypted=vault.key:/etc/credstore.encrypted/blockpost-gateway-vault \
    -E BLOCKPOST_EXCHANGE_CONFIG=/etc/blockpost-gateway/exchange.json \
    -E BLOCKPOST_VAULT_DB=/var/lib/blockpost-gateway/keys.sqlite \
    -E BLOCKPOST_VAULT_SCOPE=blockpost-gateway-v1 \
    /bin/sh -c 'export BLOCKPOST_VAULT_KEY_FILE="$${CREDENTIALS_DIRECTORY}/vault.key"; exec /usr/bin/dotnet /opt/blockpost-gateway/BlockPost.Gateway.dll "$$@"' gateway "$@"
}
```

1. На обоих узлах выполните `gateway learning enable 2m` и проверьте дедлайн командой `gateway learning status`. Открывайте окно для своей сети на время первого запроса.
2. Выполните обычный запрос через настроенный CONNECT. Если нужны туннели в обе стороны, выполните по запросу в каждом направлении.
3. Выполните `gateway learning disable` на обоих узлах. Сохраните `gateway learning fingerprints > gateway-fingerprints.json` на каждом узле и обменяйтесь отчётами по доверенному каналу. Выполните `gateway learning compare peer-fingerprints.json` и проверьте ожидаемые маршруты. При расхождении отключите затронутое направление и проверьте идентичность соседнего узла.
4. Повторите запрос после закрытия окна и перезапуска. Для переноса сохраните ключ хранилища, базу ключей, каталог `gateway-known-peers-v1` и конфигурацию маршрутов. Первоначальный SHA‑256 сохраняется при переустановке приложения с прежним хранилищем.

## 6. Исходящий CONNECT в том же Gateway

Задайте `BLOCKPOST_OUTBOUND_CONFIG` как абсолютный путь к файлу по образцу [outbound.json.example](../deploy/gateway/outbound.json.example) и запустите Gateway. Он принимает входящие туннели и слушает CONNECT на `127.0.0.1` с портом `listenPort`. Укажите этот прокси в приложениях или клиентах, которым нужен защищённый обмен. Для конкретного запроса можно передать `--proxy http://127.0.0.1:18448` в `curl`. Общесистемная настройка прокси для работы Gateway не требуется.

Каждая запись сопоставляет точный адрес назначения `authority` с именем опубликованного TCP-маршрута `route` на соседнем Gateway. Адрес, переданный приложением в CONNECT, выбирает одну из разрешённых записей. Сам Gateway открывает соединение только по настроенному адресу транспорта. Поля `quic`, `wss` и `tcp` принимают `null` для отключённых транспортов. Укажите хотя бы один адрес. Для `wss` используется `/blockpost/v1/tunnel`, для прямого TCP используется схема `tls://`.

Можно заранее задать проверенный открытый ключ соседа в поле `signingSpki`. При пустом поле используется закреплённый ключ или знакомство в открытое окно. Адреса существующих маршрутов сохраняются при переходе. Оба конца должны поддерживать новый профиль.

Подключение пробует настроенные транспорты в порядке **QUIC → WSS → TLS/TCP**. Следующий транспорт используется при недоступности предыдущего. Ошибка проверки TLS, подписи либо допуска останавливает попытку. Приложение получает успешный ответ CONNECT после подписанного подтверждения открытия туннеля.

## 7. Прямые входы QUIC и TLS/TCP

Задайте `BLOCKPOST_DIRECT_CONFIG` как абсолютный путь к файлу по образцу [direct.json.example](../deploy/gateway/direct.json.example). Укажите адреса привязки `quicAddress` и `tcpAddress`. Их можно включать отдельно. Обычный WSS продолжает принимать nginx на своём TCP-порту. Например, QUIC может использовать UDP 443, WSS TCP 443 и прямой TLS/TCP TCP 8443. Разрешите на межсетевом экране только требуемые порты и адреса партнёров.

Прямые транспорты устанавливают TLS 1.3 с ALPN `blockpost-inner-stream/1`. Укажите сертификат ECDSA с цепочкой и доступный учётной записи службы закрытый PEM-ключ в обычном файле с режимом `0400` или `0600`. Имена в адресах партнёров должны совпадать с именами в сертификате. QUIC, WSS и TLS/TCP используют одну проверку подписи BlockPost, один реестр допуска к маршрутам и общую защиту от повторного открытия.

В общем архиве есть нативные помощники QUIC в `app/quic/linux-x64/BlockPost.Quic` и `app/quic/freebsd-i386/BlockPost.Quic`. Архивы для Linux ARM64, FreeBSD x64 и FreeBSD ARM64 содержат помощники в `app/quic/linux-arm64`, `app/quic/freebsd-x64` и `app/quic/freebsd-arm64` соответственно. После установки `app/` укажите абсолютный путь к подходящему файлу в `quicHelper`. Для узла только с исходящим QUIC можно задать этот путь в `BLOCKPOST_QUIC_HELPER`. Служба Gateway запускает помощник сама. Он передаёт принятые QUIC-потоки через закрытый Unix-сокет. [Установка на Linux ARM64](LINUX-ARM64.md)

Для сборки помощника из `tools/BlockPost.Quic` используйте зависимости из `go.mod`. Для FreeBSD задайте `GOOS=freebsd`, `CGO_ENABLED=0` и `GOARCH=amd64`, `GOARCH=arm64` или `GOARCH=386` по архитектуре сервера. Для запуска самого Gateway на FreeBSD требуется нативная среда .NET и ASP.NET Core 10. Установку через systemd применяйте на Linux.

## 8. Управление входящими и исходящими туннелями

Выполняйте команды на работающем Gateway от имени пользователя службы. В примере используется функция `gateway` из раздела 5.

```sh
gateway direction status
gateway direction incoming off
gateway direction incoming on
gateway direction outgoing off
gateway direction outgoing on
```

`incoming` управляет приёмом WSS, QUIC и TLS/TCP. `outgoing` управляет туннелями, которые открывает локальный CONNECT. Команда `off` сразу завершает туннели выбранного направления и блокирует новые. `on` снова разрешает новые подключения. Второе направление сохраняет своё состояние и открытые туннели.

Оба направления включены при первой установке. Состояние хранится в `directions.json` в каталоге данных Gateway и восстанавливается после перезапуска. Команды используют локальный `direction-control/gateway.sock` рядом с сокетом обмена. Публиковать его через nginx не требуется.
