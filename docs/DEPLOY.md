# Развёртывание BlockPost Gateway

Пример рассчитан на Linux с systemd. Нативный помощник Gateway 4.0.0 принимает QUIC, WSS и TLS/TCP с единым TLS 1.3 профилем: `TLS_AES_256_GCM_SHA384`, гибридная группа `SecP384r1MLKEM1024` и сертификаты `mldsa87`. Потоки передаются через закрытые локальные Unix-сокеты. WSS использует HTTP ALPN `http/1.1` и принимает только `GET /blockpost/v1/tunnel` с `Upgrade: websocket`, `Connection: Upgrade`, версией WebSocket 13 и точным `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. Заголовок ограничен 8192 байтами и пятисекундным сроком чтения. `Forwarded` и `X-Forwarded-For` от клиента удаляются; адрес источника берётся из TCP-сокета. Остальные запросы получают страницу **BlockPost · 403 Forbidden** после успешного TLS. [Установка на FreeBSD](FREEBSD.md) · [Установка на Windows Server](WINDOWS.md)

Необязательный локальный CONNECT-прокси принимает запросы только к настроенным парам хост и порт. Он пробует включённые транспорты в порядке **QUIC → WSS → TLS/TCP**. Настройка CONNECT и прямых входов описана в разделах 6 и 7.

## 1. Подготовить сервер

На сервере установите ASP.NET Core Runtime 10, SQLite 3.37 или новее с поддержкой мьютексов и systemd с `systemd-creds`. Используйте нативный `BlockPost.Quic` из архива для архитектуры процесса Gateway. Для входа подготовьте сертификат TLS-сервера с ключом ML‑DSA‑87 и DNS-именем или IP-адресом в SAN. Каждый сертификат проверенной цепочки должен содержать ключ ML‑DSA‑87 и подпись ML‑DSA‑87. Для показа 403 браузеру нужны TLS 1.3, поддержка ML‑KEM‑1024 и ML‑DSA‑87 в TLS и доверие к предъявленной цепочке. Синхронизируйте время на обоих узлах для проверки срока сертификатов.

Проверьте архив по опубликованному файлу `.sha256` и распакуйте. В корне архива должны быть каталоги `app/` и `deploy/`. Для сборки текущего профиля из исходников нужны .NET SDK 10 и Go 1.27.4. Соберите Gateway командой `dotnet publish src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true -o ./app` и добавьте нативный помощник, как указано в разделе 7. Для опубликованного выпуска используйте документацию его тега.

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
- В `trust.json` укажите проверенную `peerIdentity` соседнего шлюза из `BLOCKPOST_PEER_IDENTITY`, роль `gateway` и имена разрешённых маршрутов из `exchange.json`. Для знакомства на первом запросе используйте пустой список `[]`.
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
```

`init` печатает `BLOCKPOST_PEER_IDENTITY` в Base64. Значение содержит идентификацию `BPI3` с открытым ключом ML‑DSA‑87. Передавайте его соседу по доверенному каналу, если закрепляете ключ заранее. Для резервной копии сохраните каталог `/var/lib/blockpost-gateway` с файлом `keys.sqlite.pq-v3`, настройки и ключ, пригодный для расшифровки на целевом узле. Зашифрованный credential systemd может быть привязан к исходному хосту.

## 3. Настроить внешние входы

Скопируйте пример прямых входов и оставьте только нужные адреса. Для WSS нативный помощник сам принимает HTTPS, отдаёт фирменную страницу и передаёт разрешённый WebSocket Upgrade через закрытый Unix-сокет. Освободите выбранный TCP-порт перед запуском. Если трафик проходит через внешний балансировщик, передавайте байты TLS до Gateway.

```sh
sudo install -m 0640 -o root -g blockpost-gateway deploy/gateway/direct.json.example /etc/blockpost-gateway/direct.json
sudoedit /etc/blockpost-gateway/direct.json
sudo systemctl edit blockpost-gateway.service
```

Добавьте путь к конфигурации входов. Следующие две строки с capability нужны для привязки непривилегированной службой к портам ниже 1024, например TCP и UDP 443. Для высоких портов оставьте только `Environment`.

```ini
[Service]
Environment=BLOCKPOST_DIRECT_CONFIG=/etc/blockpost-gateway/direct.json
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now blockpost-gateway.service
sudo systemctl show blockpost-gateway.service -p CapabilityBoundingSet -p AmbientCapabilities
sudo ss -ltnup
```

<a id="gateway-probe"></a>

## 4. Проверить подключение

В примере для Linux x64 встроенный помощник открывает TLS к WSS и отправляет обычный HTTPS-запрос. На другой платформе замените путь к помощнику. Укажите заданные в `direct.json` адрес и порт WSS.

```sh
sudo systemctl is-active blockpost-gateway.service
helper=/opt/blockpost-gateway/quic/linux-x64/BlockPost.Quic
host=gateway.example.net
response=$(mktemp)
trap 'rm -f -- "$response"' EXIT
for path in / /blockpost/v1/tunnel; do
  printf 'GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$path" "$host" |
    "$helper" dial-wss "$host:443" "$host" > "$response" || exit 1
  test "$(od -An -tu1 -N1 "$response" | tr -d '[:space:]')" = 0 || exit 1
  tail -c +2 "$response"
done
```

Оба HTTPS-запроса без Upgrade должны вернуть `403` и заголовок `BlockPost` в HTML. Клиент с подходящей поддержкой TLS может проверить тот же ответ из браузера. С разрешённого адреса выполните новый туннель к настроенному сервису. Проверьте QUIC отдельно, если он включён. Сосед подтверждает владение ключом ML‑DSA‑87 на каждом соединении. Закрепите его заранее либо выполните знакомство из раздела 5.

Проверяйте логи команды `journalctl -u blockpost-gateway.service` при сбое. Для завершения туннелей одного направления используйте команды из раздела 8.

<a id="gateway-learning"></a>

## 5. Быстро добавить доверенные серверы

При установке создаётся ключ идентификации ML‑DSA‑87. Первый CONNECT по существующему маршруту в открытое окно закрепляет идентификацию соседа на обоих концах туннеля. Для знакомства используется тот же порт. При подключении по IP укажите этот IP в SAN внешнего сертификата ML‑DSA‑87.

Команды запускаются с настройками и ключом хранилища службы.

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
4. Повторите запрос после закрытия окна и перезапуска. Для переноса сохраните ключ хранилища, файл `keys.sqlite.pq-v3`, каталог `gateway-known-peers-v3` и конфигурацию маршрутов. Отчёт отпечатков имеет версию `3`. Полный SHA‑256 сохраняется при повторной установке с тем же хранилищем.

## 6. Исходящий CONNECT в том же Gateway

Задайте `BLOCKPOST_OUTBOUND_CONFIG` как абсолютный путь к файлу по образцу [outbound.json.example](../deploy/gateway/outbound.json.example) и запустите Gateway. Он принимает входящие туннели и слушает CONNECT на `127.0.0.1` с портом `listenPort`. Укажите этот прокси в приложениях или клиентах, которым нужен защищённый обмен. Для конкретного запроса можно передать `--proxy http://127.0.0.1:18448` в `curl`. Общесистемная настройка прокси для работы Gateway не требуется.

Каждая запись сопоставляет точный адрес назначения `authority` с именем опубликованного TCP-маршрута `route` на соседнем Gateway. Адрес, переданный приложением в CONNECT, выбирает одну из разрешённых записей. Сам Gateway открывает соединение только по настроенному адресу транспорта. Поля `quic`, `wss` и `tcp` принимают `null` для отключённых транспортов. Укажите хотя бы один адрес. Для `wss` используется `/blockpost/v1/tunnel`, для прямого TCP используется схема `tls://`.

Можно заранее задать проверенный открытый ключ соседа в поле `peerIdentity`. При пустом поле используется сохранённая идентификация или знакомство в открытое окно. Адреса существующих маршрутов сохраняются при переходе. Оба конца должны поддерживать новый профиль.

Подключение пробует настроенные транспорты в порядке **QUIC → WSS → TLS/TCP**. Следующий транспорт используется при недоступности предыдущего. Ошибка проверки TLS, подписи либо допуска останавливает попытку. Приложение получает успешный ответ CONNECT после подтверждения маршрута внутри канала.

<a id="gateway-exchange-pull"></a>

### 6.1. HTTP Exchange и Pull через Gateway

Для межсерверного обмена назначьте отдельный TCP-маршрут. Gateway защищает внешний участок тем же TLS 1.3 с ML‑KEM‑1024 и ML‑DSA‑87, что и остальные туннели. Exchange и Pull сохраняют свои ключи, подписи и формат данных.

1. На принимающем узле задайте `"tunnelHttpPort": 18449` в конфигурации `BlockPost.Server`, указанной в `BLOCKPOST_EXCHANGE_CONFIG`. Это отдельный вход `127.0.0.1:18449` для `POST /blockpost/v1/exchange`. В этой конфигурации опустите поля `socketPath`, `testHttpPort`, `allowedPeerIp` и `wan`. Административный сокет задаётся отдельно. Сохраните действующие HTTP-маршруты, допуски и лимиты Exchange и Pull.
2. В `tcpRoutes` принимающего Gateway добавьте `{ "name": "http-exchange", "upstreamHost": "127.0.0.1", "upstreamPort": 18449 }`. В его файле `trust.json` закрепите проверенную `peerIdentity` отправляющего шлюза с ролью `gateway` и допуском к `http-exchange`. Закройте окно обучения на обоих шлюзах.
3. В `outbound.json` отправляющего Gateway добавьте маршрут ниже. Замените значение `peerIdentity` проверенной публичной идентификацией принимающего шлюза в формате BPI3. Порт `listenPort` для примера — `18448`.

```json
{
  "authority": "exchange-b.example.test:18449",
  "route": "http-exchange",
  "quic": "quic://gateway-b.example.net:443",
  "wss": "wss://gateway-b.example.net:443/blockpost/v1/tunnel",
  "tcp": "tls://gateway-b.example.net:8444",
  "peerIdentity": "REPLACE_WITH_RECEIVER_BPI3_IDENTITY"
}
```

4. В записи соседа в `peers` конфигурации `BLOCKPOST_LOCAL_RELAY_CONFIG` задайте `"endpoint": "http://exchange-b.example.test:18449/blockpost/v1/exchange"` и `"gatewayConnectPort": 18448`. Сохраните имеющиеся поля `name`, `signingSpki`, `encryptionSpki` и соответствующий маршрут. Имя и порт в `endpoint` должны совпадать с `authority`. Это имя маршрута для CONNECT, поэтому отдельная запись DNS для `exchange-b.example.test` не требуется. Публичный адрес принимающего Gateway задаётся в `quic`, `wss` и `tcp`.

В этом примере HTTP идёт внутри аутентифицированного туннеля. Параметр `gatewayConnectPort` направляет соединение только на локальный CONNECT отправляющего Gateway. При его недоступности или отказе Exchange и Pull получают ошибку. Прямые подключения и отдельный UDP-канал Pull в этом режиме выключены. QUIC остаётся доступным транспортом Gateway.

Обычный HTTP-сервис тоже можно назначить принимающей стороной TCP-маршрута. Для зарегистрированного `authority` HTTP-клиент должен сначала открыть CONNECT. Например, для маршрута `status.example.test:8080`:

```sh
curl --noproxy '' --proxy http://127.0.0.1:18448 --proxytunnel http://status.example.test:8080/
```

Проверьте обычный запрос Exchange и передачу Pull. Затем временно остановите локальный CONNECT на стенде и повторите оба запроса. Ожидается отказ без соединения с внешним адресом. Убедитесь с другого узла, что порт `18449` не принимает внешние подключения.

<a id="gateway-listeners"></a>

## 7. Прямые входы QUIC, WSS и TLS/TCP

Задайте `BLOCKPOST_DIRECT_CONFIG` как абсолютный путь к файлу по образцу. Укажите нужные адреса привязки `quicAddress`, `wssAddress` и `tcpAddress`. В примере QUIC использует UDP 443, WSS — TCP 443, а прямой TLS/TCP — отдельный TCP 8444. На межсетевом экране разрешите требуемые порты и адреса партнёров. [Пример прямых входов](../deploy/gateway/direct.json.example)

QUIC и прямой TCP используют внешний ALPN `blockpost-inner-stream/2`. WSS использует HTTP/1.1. Внешний и внутренний TLS 1.3 требуют ML‑KEM‑1024 и ML‑DSA‑87. Укажите PEM-цепочку ML‑DSA‑87 и закрытый PEM-ключ в обычном файле с режимом `0400` или `0600`, доступном учётной записи службы. DNS-имя или IP-адрес соседа должны совпадать с SAN сертификата.

Для собственного УЦ настройте `BLOCKPOST_PQ_CA_FILE` в окружении службы и при диагностике с помощником. Укажите абсолютный путь к PEM-файлу доверенных сертификатов ML‑DSA‑87 размером до 256 КиБ. Помощник использует этот набор для проверки внешнего TLS. При пустой переменной используется системное доверие, а для адреса IP доступен самоподписанный сертификат с совпадающим IP SAN.

Помощник `BlockPost.Quic` нужен для всех трёх транспортов и создания ключа идентификации. Gateway ищет его в `app/quic/<платформа>-<архитектура>/BlockPost.Quic` на Linux и FreeBSD и в `app/quic/BlockPost.Quic.exe` на Windows. Для нестандартного размещения задайте абсолютный путь через `BLOCKPOST_QUIC_HELPER` или `quicHelper` в `direct.json`. Сохраните право запуска. [Установка на Linux ARM64](LINUX-ARM64.md)

Для сборки помощника из `tools/BlockPost.Quic` выполните `go build -mod=readonly -trimpath -o BlockPost.Quic .` с Go 1.27.4 и зависимостями из `go.mod`. Задайте `CGO_ENABLED=0`, `GOOS` целевой ОС и `GOARCH=amd64`, `arm64` или `386` в зависимости от пакета. Для запуска на FreeBSD нужны нативные .NET и ASP.NET Core 10.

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

Оба направления включены при первой установке. Состояние хранится в `directions.json` в каталоге данных Gateway и восстанавливается после перезапуска. На Linux команды используют локальный `direction-control/gateway.sock` рядом с сокетом обмена.

<a id="gateway-migration"></a>

## 9. Перейти с прежнего профиля

1. Сохраните комплект прежнего выпуска, конфигурацию, каталог состояния и ключ разблокировки хранилища. Остановите службу. Обновите оба конца маршрута и переиздайте транспортные сертификаты и их цепочки для ML‑DSA‑87. Укажите актуальные файлы по настроенным путям сертификата и ключа.
2. От имени службы с прежним путём базы и ключом хранилища выполните `gateway init pq`. Для Windows используйте `& $gateway init pq`. Команда создаёт новый ключ ML‑DSA‑87 в отдельном файле с суффиксом `.pq-v3` и закрывает окно обучения. Получите новую идентификацию `BPI3` и проверьте её отпечаток.
3. В `trust.json` и `outbound.json` задайте проверенные значения `peerIdentity` формата `BPI3` либо подготовьте новое знакомство. Используйте `wssAddress` для встроенного входа WSS. Если на маршруте есть прокси, настройте передачу TLS до Gateway.
4. Запустите шлюзы и проверьте новые отпечатки по доверенному каналу. После закрытия окна повторите соединение. Если потребуется откат, восстановите соответствующие прежнему выпуску настройки и состояние на обоих концах.
