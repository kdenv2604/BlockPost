# Развёртывание BlockPost Gateway

Пример рассчитан на Linux с systemd. Нативный помощник Gateway 4.0.0 принимает QUIC, WSS и TLS/TCP с единым двойным гибридным профилем TLS 1.3: ML‑KEM‑1024 + эфемерный P‑384 ECDHE для установления ключа и ML‑DSA‑87 + сеансовое доказательство ECDSA P‑384 для аутентификации. Требуются `TLS_AES_256_GCM_SHA384`, группа `SecP384r1MLKEM1024` и сертификаты `mldsa87`. Потоки передаются через закрытые локальные Unix-сокеты. WSS использует HTTP ALPN `http/1.1` и принимает только `GET /blockpost/v1/tunnel` с `Upgrade: websocket`, `Connection: Upgrade`, версией WebSocket 13 и точным `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. Заголовок ограничен 8192 байтами и пятисекундным сроком чтения. Вход игнорирует `Forwarded` и `X-Forwarded-For` от клиента, адрес источника берёт из TCP-сокета. Остальные запросы получают страницу **BlockPost · 403 Forbidden** после успешного TLS. [FreeBSD](FREEBSD.md) · [macOS](MACOS.md) · [Windows Server](WINDOWS.md)

Необязательный локальный CONNECT-прокси принимает запросы только к настроенным парам хост и порт. Он пробует включённые транспорты в порядке **QUIC → WSS → TLS/TCP**. Настройка CONNECT и прямых входов описана в разделах 6 и 7.

Для QUIC помощник объявляет `max_idle_timeout` 9 секунд. При таком согласованном значении OpenSSL посылает штатный PING примерно через 4,5 секунды без обмена. При отсутствии проверенных входящих кадров в течение 8,5 секунды помощник начинает аварийное закрытие рабочего туннеля. Полсекунды оставлено на закрытие локального транспорта. После обрыва приложению нужно открыть новый TCP-сеанс.

## 1. Подготовить сервер

На сервере установите .NET и ASP.NET Core Runtime 10.0.16 или новее. Gateway требует минимум 10.0.16 и не запускается на более старой версии. Установите также SQLite 3.54.1 или новее с поддержкой мьютексов и systemd с `systemd-creds`. Используйте нативный `BlockPost.Quic` из архива для архитектуры процесса Gateway. Для входа подготовьте сертификат TLS-сервера с ключом ML‑DSA‑87 и DNS-именем или IP-адресом в SAN. Каждый сертификат проверенной цепочки должен содержать ключ ML‑DSA‑87 и подпись ML‑DSA‑87. Для показа 403 браузеру нужны TLS 1.3, группа `SecP384r1MLKEM1024`, сертификат ML‑DSA‑87 и доверие к цепочке. Синхронизируйте время на обоих узлах для проверки срока сертификатов.

Для первой установки опубликованного выпуска перейдите в корень доверенной копии репозитория. Проверьте, что `/usr/bin/dotnet --list-runtimes` показывает `Microsoft.NETCore.App` и `Microsoft.AspNetCore.App` требуемой версии. Установщику нужны OpenSSL 3.5 или новее и системная запись `libsqlite3.so.0` в `ldconfig -p`.

```sh
sudo sh install.sh 4.0.0
```

Установщик проверяет обе подписи `SHA384SUMS` и SHA-384 архива, выбирает архитектуру, устанавливает приложение, создаёт учётную запись и начальную конфигурацию и размещает unit-файлы systemd. После установки перейдите к настройке `exchange.json` и `trust.json` ниже. Если версия системной SQLite ниже 3.54.1, соберите локальную копию согласно инструкции ниже перед запуском `init`.

Для ручной установки проверьте обе подписи `SHA384SUMS` доверенными открытыми ключами выпуска и сверьте SHA-384 архива. В распакованном архиве должны быть `app/` и `deploy/`. Для сборки из исходников нужны .NET SDK 10.0.405 или новее и нативный помощник с OpenSSL из раздела 7. Соберите Gateway командой `dotnet publish src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true -p:Version=4.0.0 -o ./app`. Затем установите файлы из корня распакованного архива или репозитория.

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin blockpost-gateway
sudo install -d -m 0755 /opt/blockpost-gateway
sudo cp -R ./app/. /opt/blockpost-gateway/
sudo install -d -m 0750 -o root -g blockpost-gateway /etc/blockpost-gateway
sudo install -m 0640 -o root -g blockpost-gateway deploy/gateway/exchange.json.example /etc/blockpost-gateway/exchange.json
sudo install -m 0400 -o blockpost-gateway -g blockpost-gateway deploy/gateway/trust.json.example /etc/blockpost-gateway/trust.json
```

Настройте оба файла командой `sudoedit /etc/blockpost-gateway/exchange.json /etc/blockpost-gateway/trust.json`.

- В `exchange.json` укажите абсолютный путь к файлу локальной `libsqlite3` и порт нужного сервиса. Если путь ведёт на символьную ссылку, получите фактический путь через `readlink -f`. В шаблоне используется `127.0.0.1:8443`. Сервис должен слушать только `127.0.0.1` или `::1`.
- В `trust.json` укажите `peerIdentity` соседнего шлюза из его `BLOCKPOST_OUTGOING_PEER_IDENTITY`, роль `gateway` и имена разрешённых маршрутов. Для первого знакомства оставьте пустой список `[]`.
- Держите каталоги и файлы состояния отдельно от каталога приложения, чтобы обновлять бинарники без переноса ключей и базы.

Если дистрибутив поставляет SQLite версии ниже 3.54.1, из корня доверенной копии репозитория соберите проверяемую SQLite 3.55.0 с Python 3 и компилятором C. Укажите `/opt/blockpost-gateway/libsqlite3.so.0` в `sqliteLibrary` перед инициализацией. Системная библиотека при этом остаётся доступной остальным приложениям.

```sh
sqlite_build=$(mktemp -d)
python3 -B checks/gateway-quickstart/build-native.py --sqlite-only --output-dir "$sqlite_build/out" &&
    sudo install -o root -g root -m 0644 "$sqlite_build/out/libsqlite3.so.0" /opt/blockpost-gateway/libsqlite3.so.0 &&
    rm -- "$sqlite_build/out/libsqlite3.so.0" && rmdir -- "$sqlite_build/out" "$sqlite_build"
```

## 2. Создать ключи и запустить Gateway

Команду создания ключа хранилища выполните один раз. Для существующей установки используйте её прежний ключ. При ручной установке сначала установите unit-файлы командой `sudo install -m 0644 deploy/gateway/systemd/*.service /etc/systemd/system/`. После штатного установщика unit-файлы уже на месте.

```sh
sudo install -d -m 0700 /etc/credstore.encrypted
openssl rand 32 | sudo systemd-creds encrypt --name=vault.key - /etc/credstore.encrypted/blockpost-gateway-vault
sudo chmod 0600 /etc/credstore.encrypted/blockpost-gateway-vault
sudo systemctl daemon-reload
sudo systemctl start blockpost-gateway-init.service
sudo journalctl -u blockpost-gateway-init.service -n 10 -o cat
```

На сервере с TPM 2.0 ключ можно привязать к хосту и TPM, добавив `--with-key=host+tpm2` к `systemd-creds encrypt`. Для переезда сохраните защищённую резервную копию исходного ключа хранилища отдельно от данных. Проверьте восстановление до смены хоста или TPM.

`init` печатает `BLOCKPOST_INCOMING_PEER_IDENTITY` и `BLOCKPOST_OUTGOING_PEER_IDENTITY` в Base64. Каждое направление использует собственную пару ML‑DSA‑87 и ECDSA P‑384. Передавайте соседу по доверенному каналу идентификатор того направления, которое он проверяет. Для резервной копии сохраните `/var/lib/blockpost-gateway`, настройки и отдельную копию ключа хранилища. Активные пары находятся в `keys.sqlite.pq-v4-incoming` и `keys.sqlite.pq-v4-outgoing`. Зашифрованный credential systemd может быть привязан к исходному хосту.

## 3. Настроить внешние входы

Из корня доверенной копии репозитория скопируйте пример прямых входов и оставьте только нужные адреса. На Linux ARM64 замените `linux-x64` в значении `quicHelper` на `linux-arm64`. Для WSS нативный помощник сам принимает HTTPS, отдаёт фирменную страницу и передаёт разрешённый WebSocket Upgrade через закрытый Unix-сокет. Освободите выбранный TCP-порт перед запуском. Если трафик проходит через внешний балансировщик, передавайте байты TLS до Gateway.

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

<a id="gateway-capacity"></a>

### Лимит одновременных туннелей

Чтобы разрешить до 64 одновременных входящих туннелей, измените число в существующем `exchange.json`, указанном в `BLOCKPOST_EXCHANGE_CONFIG`.

```json
"maximumConcurrentTunnels": 64
```

Этот лимит общий для входящих QUIC, WSS и TLS/TCP. Исходящий локальный CONNECT использует то же значение для своего отдельного лимита. Каждый нативный вход обслуживает до 32 соединений одновременно. Чтобы принять до 64 входящих туннелей, включите минимум два транспорта. Распределите нагрузку между ними через исходящие маршруты соседей, оставив запас на QUIC для новых соединений.

По приведённой схеме Linux файл находится в `/etc/blockpost-gateway/exchange.json`. После изменения перезапустите службу в окно работ и проверьте её состояние.

```sh
sudo systemctl restart blockpost-gateway.service
sudo systemctl is-active blockpost-gateway.service
```

На каждой настроенной точке выполните новое подключение и проверьте передачу данных. Перед увеличением нагрузки измерьте на сервере расход памяти, загрузку CPU, число открытых файлов и ошибки соединений при одновременных туннелях.

Пределы установления входящего соединения задаются отдельно. `preAuthTimeoutSeconds` ограничивает время внутренней аутентификации и чтения имени маршрута, по умолчанию 5 секунд. `maximumPendingHandshakes` даёт 16 мест для одновременных рукопожатий, а `maximumPendingHandshakesPerIp` пропускает до двух с одного IP. Настраивайте последний предел с учётом соседей за общим NAT.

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

Оба HTTPS-запроса без Upgrade должны вернуть `403` и заголовок `BlockPost` в HTML. Клиент с подходящей поддержкой TLS может проверить тот же ответ из браузера. С разрешённого адреса выполните новый туннель к настроенному сервису. Проверьте QUIC отдельно, если он включён. Внутренний канал подтверждает владение ML‑DSA‑87 взаимным TLS и отдельным доказательством ECDSA P‑384, привязанным к сеансу. Закрепите идентичность заранее либо выполните знакомство из раздела 5.

Проверяйте логи команды `journalctl -u blockpost-gateway.service` при сбое. Для завершения туннелей одного направления используйте команды из раздела 8.

<a id="gateway-learning"></a>

## 5. Быстро добавить доверенные серверы

Первый CONNECT по существующему маршруту записывает идентификаторы соседей на обоих шлюзах для сверки. Допуск к сервису появляется после подтверждения отпечатков. Знакомство использует те же внешние порты, что и обычный туннель. При подключении по IP укажите этот IP в SAN внешнего сертификата ML‑DSA‑87.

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

1. В `outbound.json` включите `allowLearning` для маршрутов знакомства. На обоих узлах выполните `gateway learning enable 2m --from 192.0.2.0/28`, заменив пример входящими IP или CIDR партнёров. Несколько адресов и сетей разделяйте запятыми. Максимальная длительность окна — один час. Дедлайн показывает `gateway learning status`.
2. Выполните запрос через настроенный CONNECT. Если нужны туннели в обе стороны, сделайте по одному запросу в каждом направлении. При первом знакомстве CONNECT отвечает `403`, а `gateway learning pending` показывает кандидата.
3. Закройте окна командой `gateway learning disable`. На обоих узлах выполните `gateway learning fingerprints > gateway-fingerprints.json` и обменяйтесь отчётами по доверенному каналу. Выполните `gateway learning compare peer-fingerprints.json` и сверьте маршруты и полные отпечатки SHA‑384 с учётом направления каждого подключения.
4. Выполните `gateway learning approve SHA384:...` для каждого проверенного отпечатка нужного направления. Чтобы удалить кандидата, используйте `gateway learning reject SHA384:...`. Проверьте обычный запрос, затем повторите его после перезапуска. Для переноса сохраните ключ хранилища, оба файла рабочих пар, `exchange.sqlite` с допусками и конфигурацию маршрутов.

## 6. Исходящий CONNECT в том же Gateway

Задайте `BLOCKPOST_OUTBOUND_CONFIG` как абсолютный путь к файлу по образцу [outbound.json.example](../deploy/gateway/outbound.json.example) и запустите Gateway. Он принимает входящие туннели и слушает CONNECT на `127.0.0.1` с портом `listenPort`. Укажите этот прокси в приложениях или клиентах, которым нужен защищённый обмен. Для запроса к HTTP-сервису выполните `curl --noproxy '' --proxy http://127.0.0.1:18448 --proxytunnel http://service.example:8443/`, подставив настроенный `authority` и нужный путь. Общесистемная настройка прокси для работы Gateway не требуется.

Каждая запись сопоставляет точный адрес назначения `authority` с именем опубликованного TCP-маршрута `route` на соседнем Gateway. Адрес, переданный приложением в CONNECT, выбирает одну из разрешённых записей. Сам Gateway открывает соединение только по настроенному адресу транспорта. Поля `quic`, `wss` и `tcp` принимают `null` для отключённых транспортов. Укажите хотя бы один адрес. Для `wss` используется `/blockpost/v1/tunnel`, для прямого TCP используется схема `tls://`.

Заполните `peerIdentity` проверенным `BLOCKPOST_INCOMING_PEER_IDENTITY` соседа. Для первого знакомства задайте `"peerIdentity": null` и `"allowLearning": true` для нужного маршрута.

Для ограничения локального CONNECT задайте `proxyTokenCredential` в `outbound.json`. Значение — имя файла внутри каталога systemd `CREDENTIALS_DIRECTORY`. Запишите в него случайный токен не менее 32 байт в формате Base64url без `=`. Передайте его клиенту защищённым способом. Для HTTP Basic используйте имя `blockpost` и этот токен как пароль. Запрос без правильного токена получает `407`.

На Linux доступ к порту локального CONNECT можно ограничить по UID приложения правилом `nftables` с `meta skuid`. Для IPv4 loopback правило в цепочке `output` может выглядеть так. Подставьте фактический порт CONNECT и UID приложения.

```nft
oifname "lo" ip daddr 127.0.0.1 tcp dport 18448 meta skuid != 1001 reject with tcp reset
```

Можно заранее задать проверенный открытый ключ соседа в поле `peerIdentity`. При пустом поле используется сохранённая идентификация или знакомство в открытое окно. Адреса существующих маршрутов сохраняются при переходе. Оба конца должны поддерживать новый профиль.

Подключение пробует настроенные транспорты в порядке **QUIC → WSS → TLS/TCP**. Следующий транспорт используется при недоступности предыдущего. Ошибка проверки TLS, подписи либо допуска останавливает попытку. Приложение получает успешный ответ CONNECT после подтверждения маршрута внутри канала.

<a id="gateway-exchange-pull"></a>

### 6.1. HTTP Exchange и Pull через Gateway

Для межсерверного обмена назначьте отдельный TCP-маршрут. Gateway защищает внешний участок тем же двойным гибридным TLS 1.3, что и остальные туннели: ML‑KEM‑1024 + эфемерный P‑384 ECDHE для установления ключа, ML‑DSA‑87 + сеансовое доказательство ECDSA P‑384 для аутентификации. Exchange и Pull сохраняют свои ключи, подписи и формат данных.

1. На принимающем узле задайте `"tunnelHttpPort": 18449` в конфигурации `BlockPost.Server`, указанной в `BLOCKPOST_EXCHANGE_CONFIG`. Это отдельный вход `127.0.0.1:18449` для `POST /blockpost/v1/exchange`. В этой конфигурации опустите поля `socketPath`, `testHttpPort`, `allowedPeerIp` и `wan`. Административный сокет задаётся отдельно. Сохраните действующие HTTP-маршруты, допуски и лимиты Exchange и Pull.
2. В `tcpRoutes` принимающего Gateway добавьте `{ "name": "http-exchange", "upstreamHost": "127.0.0.1", "upstreamPort": 18449 }`. В его файле `trust.json` закрепите проверенную `peerIdentity` отправляющего шлюза с ролью `gateway` и допуском к `http-exchange`. Закройте окно обучения на обоих шлюзах.
3. В `outbound.json` отправляющего Gateway добавьте маршрут ниже. Замените значение `peerIdentity` проверенным публичным идентификатором принимающего шлюза в формате BPI4. Порт `listenPort` для примера — `18448`.

```json
{
  "authority": "exchange-b.example.test:18449",
  "route": "http-exchange",
  "quic": "quic://gateway-b.example.net:443",
  "wss": "wss://gateway-b.example.net:443/blockpost/v1/tunnel",
  "tcp": "tls://gateway-b.example.net:8444",
  "peerIdentity": "REPLACE_WITH_RECEIVER_BPI4_IDENTITY"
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

Для первого знакомства по IP без общего УЦ можно создать самоподписанный транспортный сертификат. Выполните в закрытом каталоге с OpenSSL 3.5 или новее. Подставьте адрес шлюза вместо `192.0.2.10` и задайте подходящий срок действия вместо `30`.

```sh
umask 077
openssl req -x509 -newkey ML-DSA-87 -noenc -days 30 \
  -subj '/CN=192.0.2.10' -addext 'subjectAltName=IP:192.0.2.10' \
  -addext 'basicConstraints=critical,CA:FALSE' -addext 'extendedKeyUsage=serverAuth' \
  -addext 'keyUsage=critical,digitalSignature' -keyout privkey.pem -out fullchain.pem
```

Укажите эти файлы в `direct.json`. Такой сертификат подходит для маршрута на этот IP без отдельного файла доверенного УЦ. Доверие к постоянной идентичности соседа устанавливается сверкой отпечатка и подтверждением.

QUIC и прямой TCP используют внешний ALPN `blockpost-inner-stream/3`, WSS использует `http/1.1`. Внутренний TLS использует ALPN `blockpost-inner/4`. TLS 1.3 требует группу `SecP384r1MLKEM1024` (ML‑KEM‑1024 + эфемерный P‑384 ECDHE) и сертификаты ML‑DSA‑87; внутренний канал дополнительно требует сеансовое доказательство ECDSA P‑384. Укажите PEM-цепочку ML‑DSA‑87 и закрытый PEM-ключ в обычном файле с режимом `0400` или `0600`, доступном учётной записи службы. DNS-имя или IP-адрес соседа должны совпадать с SAN сертификата.

В окружении службы и при диагностике укажите `BLOCKPOST_PQ_CA_FILE` с абсолютным путём к PEM-файлу доверенных сертификатов ML‑DSA‑87 размером до 256 КиБ. Это позволяет проверять цепочки при подключении по DNS-имени после переноса Gateway на другой сервер. При пустой переменной помощник обращается к путям доверия OpenSSL. Если сосед задан IP-адресом, при пустой переменной доступен самоподписанный сертификат с совпадающим IP SAN.

Чтобы потребовать клиентский сертификат на входах, задайте `"requireCarrierClientCertificate": true` в `direct.json` и доверенный УЦ через `BLOCKPOST_PQ_CA_FILE`. На подключающейся стороне добавьте в `outbound.json` абсолютные `clientCertificateFile` и `clientPrivateKeyFile`. Исходящий сертификат использует свой ключ ML‑DSA‑87 и назначение `clientAuth`. Для входа подготовьте другой ключ и сертификат `serverAuth`. WSS в этом режиме выдаёт страницу 403 после проверки сертификата клиента.

Помощник `BlockPost.Quic` нужен для всех трёх транспортов и создания ключа идентификации. Gateway ищет его в `app/quic/<платформа>-<архитектура>/BlockPost.Quic` на Linux и FreeBSD и в `app/quic/BlockPost.Quic.exe` на Windows. Для нестандартного размещения задайте абсолютный путь через `BLOCKPOST_QUIC_HELPER` или `quicHelper` в `direct.json`. Сохраните право запуска. [Установка на Linux ARM64](LINUX-ARM64.md)

Для сборки помощника используйте исходники `tools/blockpost-tls` и проверенный OpenSSL 4.1.1. Инструкция содержит команды проверки исходников, сборки и запуска CTest, а также таблицу целей OpenSSL для всех поддерживаемых архитектур. В архиве Gateway OpenSSL входит в состав нативного помощника. [Сборка нативного помощника](../tools/blockpost-tls/OPENSSL-SOURCE.md)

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

## 9. Выпустить корень и ротировать ключи

Сроки задаются администратором в `exchange.json`:

```json
"identityRotationAfterDays": 14,
"identityLifetimeDays": 21
```

Это значения по умолчанию: срок действия — 21 день, ротация становится рекомендованной за 7 дней до истечения, то есть примерно на 14-й день. Укажите оба значения для конкретной пары серверов. `identityLifetimeDays` может быть от 2 до 366, `identityRotationAfterDays` — от 1 до срока действия, но меньше него. Например, для узлов, которые обычно встречаются раз в квартал, можно задать 120 и 90: новая пара будет действовать 120 дней, а команда статуса заранее покажет начало периода ротации. Изменённые сроки применяются при следующих командах выпуска или ротации; уже открытые туннели продолжают работать.

Проверьте сроки командой `gateway identity status [incoming|outgoing]`. `rotation-due` означает, что пора выпустить следующее поколение; `expired` означает, что удостоверение уже истекло и новые соединения с ним не пройдут. Оператор запускает смену командой `gateway identity rotate <incoming|outgoing> --not-after <UTC>`. Укажите время в UTC в формате `yyyy-MM-ddTHH:mm:ssZ`, не дальше настроенного `identityLifetimeDays`.

Для первого корня выполните `gateway identity init-root <incoming|outgoing> --not-after <UTC>`. Из вывода возьмите `BLOCKPOST_PEER_IDENTITY` выбранного направления. Сверьте его SHA‑384 по доверенному каналу и закрепите `BPR1` у соседей. Закрытые корни хранятся в зашифрованных файлах `keys.sqlite.pq-v4-incoming-root` и `keys.sqlite.pq-v4-outgoing-root`. Сохраните их вместе с рабочими сейфами и копией ключа хранилища.

Команда выдаёт новое поколение с прежним корнем выбранного направления. Сейф заменяется атомарно. Gateway загружает идентичность заново для каждого рукопожатия, поэтому новые подключения используют новое поколение без перезапуска службы; уже установленные туннели сохраняются до закрытия, повышения допустимого минимального поколения или отзыва. Для автоматической смены соседям закрепляйте `BPR1`, а не отпечаток отдельного `BPI4`.

- `gateway peer list` показывает изученные привязки и их статус.
- `gateway peer min-serial SHA384:... 2` сохраняет минимальное поколение для корня и закрывает действующие туннели этого корня с более ранним поколением.
- `gateway peer revoke SHA384:...` отзывает указанный корень или рабочий ключ и закрывает связанные туннели. Запрет действует после перезапуска. Отдельно настроенные допуски по рабочему ключу проверяйте по его собственному отпечатку.

Команды отзыва и повышения минимального поколения используют локальный сокет управления работающего Gateway. Для принятия проверьте существующий туннель, затем новое соединение и поведение после перезапуска.

## 10. Перейти с прежнего профиля

1. Сохраните комплект прежнего выпуска, конфигурацию, каталог состояния и ключ разблокировки хранилища. Остановите службу. Обновите оба конца маршрута и переиздайте транспортные сертификаты и их цепочки для ML‑DSA‑87. Укажите актуальные файлы по настроенным путям сертификата и ключа.
2. От имени службы с прежним путём базы и ключом хранилища выполните `gateway init pq`. Для Windows используйте `& $gateway init pq`. Команда подготавливает раздельные рабочие пары и закрывает окно обучения. Получите оба новых идентификатора и сверьте отпечатки SHA‑384.
3. В `trust.json` задайте исходящий `peerIdentity` соседа, а в `outbound.json` — его входящий идентификатор. Для автообучения используйте порядок сверки из раздела 5. Используйте `wssAddress` для встроенного входа WSS. Если на маршруте есть прокси, настройте передачу TLS до Gateway.
4. Запустите шлюзы и проверьте новые отпечатки по доверенному каналу. После закрытия окна повторите соединение. Если потребуется откат, восстановите соответствующие прежнему выпуску настройки и состояние на обоих концах.
