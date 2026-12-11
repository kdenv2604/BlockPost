# BlockPost Gateway на Windows Server

Используйте Windows Server 2022 или новее на x64 либо Windows 11 с .NET и ASP.NET Core Runtime 10.0.16 или новее. Более старый runtime не подходит: собранный Gateway требует минимум 10.0.16. Установите нативную SQLite версии 3.54.1 или новее с поддержкой мьютексов. Выберите Gateway, помощник и SQLite для архитектуры процесса. Нативный `BlockPost.Quic.exe` принимает WSS, TLS/TCP и QUIC по TLS 1.3 с двойным гибридным профилем: ML‑KEM‑1024 + эфемерный P‑384 ECDHE для установления ключа, ML‑DSA‑87 + сеансовое доказательство ECDSA P‑384 для аутентификации. Потоки передаются Gateway через закрытые локальные Unix-сокеты. Gateway также может принимать локальный CONNECT для выбранных приложений.

## Установить файлы и задать права

Выполняйте команды в PowerShell от администратора. Сверьте результат `Get-FileHash -Algorithm SHA256 <архив>` с файлом `.sha256` выпуска. Распакуйте ZIP и скопируйте содержимое его каталога `app` в `C:\ProgramData\BlockPost\app`. Установите PEM-цепочку с ключами и подписями ML‑DSA‑87 и закрытый ключ сервера в `tls`. Поместите `sqlite3.dll` в `sqlite`. DNS-имя или IP Gateway должно быть в SAN сертификата.

Скопируйте примеры из `deploy/gateway/windows` в `config` и уберите расширение `.example`. Добавьте `trust.json` из `deploy/gateway/trust.json.example`. Укажите локальный сервис, сертификаты и допуск `peerIdentity` для доверенных шлюзов. Для первого знакомства используйте `[]` в `trust.json`. Каталог, заданный родительской частью `socketPath`, должен быть физическим и доступным для записи службе. Gateway создаёт там отдельные каталоги с ACL владельца для локальных сокетов.

```powershell
$root = 'C:\ProgramData\BlockPost'
$gateway = "$root\app\BlockPost.Gateway.exe"
$service = 'BlockPostGateway'
$identity = "NT SERVICE\$service"
$command = '"{0}" serve' -f $gateway
New-Service -Name $service -DisplayName 'BlockPost Gateway' -BinaryPathName $command -StartupType Automatic
sc.exe config $service obj= $identity
if ($LASTEXITCODE -ne 0) { throw 'Не удалось назначить учётную запись службы.' }

New-Item -ItemType Directory -Force -Path "$root\state", "$root\credentials" | Out-Null
icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${identity}:(OI)(CI)RX"
if ($LASTEXITCODE -ne 0) { throw 'Не удалось ограничить доступ к каталогу Gateway.' }
icacls.exe "$root\state" /grant:r "${identity}:(OI)(CI)M"
if ($LASTEXITCODE -ne 0) { throw 'Не удалось разрешить службе запись состояния.' }
```

Проверьте, что вложенные каталоги и файлы наследуют эти разрешения. Если при переносе сохранились явные разрешения исходных файлов, ограничьте их до запуска. Служба читает конфигурацию и файлы ключей. Запись ей нужна в `state`.

## Инициализировать и запустить

Создавайте ключ хранилища только при новой установке. При обновлении используйте прежний файл ключа и прежний каталог состояния.

```powershell
$keyFile = "$root\credentials\vault.key"
if (!(Test-Path -LiteralPath $keyFile)) {
    [IO.File]::WriteAllBytes($keyFile, [Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
}

$settings = @{
    BLOCKPOST_EXCHANGE_CONFIG = "$root\config\exchange.json"
    BLOCKPOST_WINDOWS_CONFIG = "$root\config\listeners.json"
    BLOCKPOST_DIRECT_CONFIG = "$root\config\direct.json"
    BLOCKPOST_VAULT_DB = "$root\state\keys.sqlite"
    BLOCKPOST_VAULT_KEY_FILE = $keyFile
    BLOCKPOST_VAULT_SCOPE = 'blockpost-gateway-v1'
}
foreach ($entry in $settings.GetEnumerator()) {
    [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
}
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$service" -Name Environment `
    -PropertyType MultiString -Value ([string[]]($settings.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })) -Force | Out-Null

& $gateway init
if ($LASTEXITCODE -ne 0) { throw 'Инициализация Gateway завершилась ошибкой.' }
Start-Service -Name $service
Get-Service -Name $service
& $gateway direction status
```

Параметр `wssAddress` задаётся в `direct.json`. Отдельный `listeners.json` можно оставить для WSS при прежней структуре конфигурации. Для установки только с WSS оставьте `wssAddress` в `direct.json` либо используйте `listeners.json`. Для исходящих туннелей добавьте `BLOCKPOST_OUTBOUND_CONFIG` с абсолютным путём. Помощник по умолчанию берётся из `app\quic\BlockPost.Quic.exe`. [Общий пример CONNECT](../deploy/gateway/outbound.json.example)

В Windows Firewall откройте нужные порты для адресов партнёров. В примерах используются TCP 443 для WSS, UDP 443 для QUIC и TCP 8444 для прямого TLS/TCP. Клиент с поддержкой TLS 1.3, `SecP384r1MLKEM1024`, сертификатов ML‑DSA‑87 и доверием к цепочке увидит фирменный ответ `403` на порту WSS. Полный двойной гибридный профиль также требует сеансовое доказательство ECDSA P‑384 внутри аутентифицированного канала. При перезапуске службы настройки направлений сохраняются. Команды `direction incoming|outgoing on|off` выполняйте локально в PowerShell с повышенными правами. [Проверка HTTPS](DEPLOY.md#gateway-probe)

Для 64 одновременных входящих туннелей задайте `"maximumConcurrentTunnels": 64` в `C:\ProgramData\BlockPost\config\exchange.json`. Выполните `Restart-Service -Name BlockPostGateway`, затем `Get-Service -Name BlockPostGateway`. [Лимиты и проверка нагрузки](DEPLOY.md#gateway-capacity)

## Настроить знакомство шлюзов

Для знакомства используется штатный транспорт по уже настроенному маршруту. Для подключения по IP можно использовать самоподписанный сертификат ML‑DSA‑87 с этим IP в SAN. Откройте окно через `& $gateway learning enable 2m --from 192.0.2.0/28`, подставив реальные адреса партнёров. После первого запроса закройте окна, сверьте полные отпечатки SHA‑384 и подтвердите их через `& $gateway learning approve SHA384:...`. При переходе с прежнего профиля остановите службу, переиздайте транспортные сертификаты, выполните `& $gateway init pq` с прежним хранилищем и заново закрепите проверенные идентификаторы. [Обучение и CONNECT](DEPLOY.md#gateway-learning) · [Переход с прежнего профиля](DEPLOY.md#gateway-migration)

```powershell
& $gateway learning enable 2m
& $gateway learning status
& $gateway learning disable
& $gateway learning fingerprints
```
