# Развёртывание BlockPost Gateway

Пример рассчитан на Linux с systemd. Нативный помощник Gateway принимает QUIC, WSS и TLS/TCP, проверяет TLS 1.3 с X25519MLKEM768 и передаёт потоки Gateway через закрытые локальные Unix-сокеты. На всех трёх транспортах используется внутренний профиль `blockpost-hybrid-tls13-v2` с двумя подписями и общим реестром разрешённых TCP-маршрутов. HTTPS-запрос без WebSocket на вход WSS получает страницу **BlockPost · 403 Forbidden** после успешного TLS. [Установка на FreeBSD](FREEBSD.md) · [Установка на Windows Server](WINDOWS.md)

Необязательный локальный CONNECT-прокси принимает запросы только к настроенным парам хост и порт. Он пробует включённые транспорты в порядке **QUIC → WSS → TLS/TCP**. Настройка CONNECT и прямых входов описана в разделах 6 и 7.

## 1. Подготовить сервер

На сервере установите ASP.NET Core Runtime 10, SQLite 3.37 или новее с поддержкой мьютексов и systemd с `systemd-creds`. Используйте нативный `BlockPost.Quic` из архива для архитектуры процесса Gateway. Для входа подготовьте сертификат TLS-сервера с DNS-именем или IP-адресом в SAN, ключом ECDSA P‑384 и подписью SHA‑384. Те же требования действуют для каждого сертификата проверенной цепочки. Браузеру для показа 403 нужны поддержка X25519MLKEM768 и доверие к предъявленному сертификату. Синхронизируйте время на обоих узлах для проверки срока сертификатов.

Проверьте архив по опубликованному файлу `.sha256` и распакуйте. В корне архива должны быть каталоги `app/` и `deploy/`. Для сборки из исходников нужны .NET SDK 10 и Go 1.26.4. Соберите Gateway командой `dotnet publish src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true -o ./app` и добавьте нативный помощник, как указано в разделе 7. [Документация Gateway 1.2.5](https://github.com/kdenv2604/BlockPost-Post-Quantum/blob/v1.2.5/docs/DEPLOY.md)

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

`init` печатает `BLOCKPOST_PEER_IDENTITY` в Base64. Значение содержит пару открытых ключей `BPI2`. Передавайте это значение соседу по доверенному каналу, если закрепляете пару заранее. Для резервной копии сохраните каталог `/var/lib/blockpost-gateway`, настройки и ключ, пригодный для расшифровки на целевом узле. Зашифрованный credential systemd может быть привязан к исходному хосту.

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

## 4. Проверить подключение

```sh
sudo systemctl is-active blockpost-gateway.service
curl --tlsv1.3 --curves X25519MLKEM768 -i https://gateway.example.net/
curl --tlsv1.3 --curves X25519MLKEM768 -i https://gateway.example.net/blockpost/v1/tunnel
```

Используйте curl с TLS-библиотекой, поддерживающей группу X25519MLKEM768, например OpenSSL 3.5 или новее. Оба HTTPS-запроса без Upgrade должны вернуть `403` и заголовок `BlockPost` в HTML. С разрешённого адреса выполните новый туннель к настроенному сервису. Проверьте QUIC отдельно, если он включён. Сосед повторно доказывает владение ключами ECDSA P‑384 и ML‑DSA‑65 на каждом соединении. Закрепите пару заранее либо выполните знакомство из раздела 5.

Проверяйте логи команды `journalctl -u blockpost-gateway.service` при сбое. Для завершения туннелей одного направления используйте команды из раздела 8.

<a id="gateway-learning"></a>

## 5. Быстро добавить доверенные серверы

При установке создаётся пара ключей идентификации ECDSA P‑384 и ML‑DSA‑65. Первый CONNECT по существующему маршруту в открытое окно закрепляет обе пары на концах туннеля. Для знакомства используется тот же порт. При подключении по IP укажите этот IP в SAN внешнего сертификата ECDSA P‑384.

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
4. Повторите запрос после закрытия окна и перезапуска. Для переноса сохраните ключ хранилища, базу ключей, каталог `gateway-known-peers-v2` и конфигурацию маршрутов. Полный SHA‑256 сохраняется при повторной установке с тем же новым хранилищем.

## 6. Исходящий CONNECT в том же Gateway

Задайте `BLOCKPOST_OUTBOUND_CONFIG` как абсолютный путь к файлу по образцу [outbound.json.example](../deploy/gateway/outbound.json.example) и запустите Gateway. Он принимает входящие туннели и слушает CONNECT на `127.0.0.1` с портом `listenPort`. Укажите этот прокси в приложениях или клиентах, которым нужен защищённый обмен. Для конкретного запроса можно передать `--proxy http://127.0.0.1:18448` в `curl`. Общесистемная настройка прокси для работы Gateway не требуется.

Каждая запись сопоставляет точный адрес назначения `authority` с именем опубликованного TCP-маршрута `route` на соседнем Gateway. Адрес, переданный приложением в CONNECT, выбирает одну из разрешённых записей. Сам Gateway открывает соединение только по настроенному адресу транспорта. Поля `quic`, `wss` и `tcp` принимают `null` для отключённых транспортов. Укажите хотя бы один адрес. Для `wss` используется `/blockpost/v1/tunnel`, для прямого TCP используется схема `tls://`.

Можно заранее задать проверенную пару открытых ключей соседа в поле `peerIdentity`. При пустом поле используется сохранённая пара или знакомство в открытое окно. Адреса существующих маршрутов сохраняются при переходе. Оба конца должны поддерживать новый профиль.

Подключение пробует настроенные транспорты в порядке **QUIC → WSS → TLS/TCP**. Следующий транспорт используется при недоступности предыдущего. Ошибка проверки TLS, подписи либо допуска останавливает попытку. Приложение получает успешный ответ CONNECT после подтверждения маршрута внутри канала.

<a id="gateway-listeners"></a>

## 7. Прямые входы QUIC, WSS и TLS/TCP

Задайте `BLOCKPOST_DIRECT_CONFIG` как абсолютный путь к файлу по образцу. Укажите нужные адреса привязки `quicAddress`, `wssAddress` и `tcpAddress`. В примере QUIC использует UDP 443, WSS — TCP 443, а прямой TLS/TCP — отдельный TCP 8444. На межсетевом экране разрешите требуемые порты и адреса партнёров. [Пример прямых входов](../deploy/gateway/direct.json.example)

QUIC и прямой TCP используют внешний ALPN `blockpost-inner-stream/1`, WSS — HTTP/1.1. Каждый внешний и внутренний TLS 1.3 требует X25519MLKEM768. Укажите цепочку ECDSA P‑384/SHA‑384 и закрытый PEM-ключ в обычном файле с режимом `0400` или `0600`, доступный учётной записи службы. DNS или IP в адресе соседа должен совпадать с SAN сертификата.

Помощник `BlockPost.Quic` нужен для всех трёх транспортов и создания пары ключей. Gateway ищет его в `app/quic/<платформа>-<архитектура>/BlockPost.Quic` на Linux и FreeBSD и в `app/quic/BlockPost.Quic.exe` на Windows. Для нестандартного размещения задайте абсолютный путь через `BLOCKPOST_QUIC_HELPER` или `quicHelper` в `direct.json`. Сохраните право запуска. [Установка на Linux ARM64](LINUX-ARM64.md)

Для сборки помощника из `tools/BlockPost.Quic` выполните `go build -trimpath -o BlockPost.Quic .` с зависимостями из `go.mod`. Задайте `CGO_ENABLED=0`, `GOOS` целевой ОС и `GOARCH=amd64`, `arm64` или `386` в зависимости от пакета. Для запуска на FreeBSD нужны нативные .NET и ASP.NET Core 10.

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

1. Сохраните комплект прежнего выпуска, конфигурацию, каталог состояния и ключ разблокировки хранилища. Остановите службу. Обновите оба конца маршрута и подготовьте новую цепочку ECDSA P‑384/SHA‑384, если прежняя ей не соответствует.
2. От имени службы с прежней базой и ключом хранилища выполните `gateway init hybrid`. Команда создаёт новую гибридную идентификацию и закрывает окно обучения. Для Windows используйте `& $gateway init hybrid`. Старый отпечаток заменяется новым.
3. В `trust.json` и `outbound.json` замените прежние значения `signingSpki` и `encryptionSpki` на проверенное `peerIdentity` или подготовьте новое знакомство. Используйте `wssAddress` для встроенного входа WSS. Уберите TLS-терминацию прежнего прокси на этом маршруте.
4. Запустите шлюзы и проверьте новые отпечатки по доверенному каналу. После закрытия окна повторите соединение. Если потребуется откат, восстановите соответствующие прежнему выпуску настройки и состояние на обоих концах.
