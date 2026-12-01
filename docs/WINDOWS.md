# BlockPost Gateway на Windows Server

Используйте Windows Server 2022 или новее на x64 либо Windows 11 с ASP.NET Core Runtime 10. Установите нативную SQLite версии 3.37 или новее с поддержкой мьютексов. Выберите сборку Gateway и SQLite для той же архитектуры, что и Windows. Gateway принимает WSS и отдельный вход знакомства по mTLS напрямую через Kestrel. TLS/TCP и QUIC включаются отдельной конфигурацией. Один процесс также принимает локальный CONNECT для выбранных приложений.

## Установить файлы и задать права

Выполняйте команды в PowerShell от администратора. Сверьте результат `Get-FileHash -Algorithm SHA256 <архив>` с файлом `.sha256` выпуска. Распакуйте ZIP и скопируйте содержимое его каталога `app` в `C:\ProgramData\BlockPost\app`. Установите собственные PEM-сертификаты и закрытые ключи в `tls`. Поместите `sqlite3.dll` в `sqlite`. Имя в сертификате должно совпадать с именем Gateway, которым пользуются партнёры.

Скопируйте примеры из `deploy/gateway/windows` в `config` и уберите расширение `.example`. Добавьте `trust.json` из `deploy/gateway/trust.json.example`. Укажите свой локальный порт, сертификаты и правила доступа к маршрутам. При отсутствии известных узлов используйте `[]` в `trust.json`. `socketPath` на Windows задаёт уникальный идентификатор локальных каналов управления. По этому пути сокет не создаётся.

```powershell
$root = 'C:\ProgramData\BlockPost'
$dotnet = "$env:ProgramFiles\dotnet\dotnet.exe"
$gateway = "$root\app\BlockPost.Gateway.dll"
$service = 'BlockPostGateway'
$identity = "NT SERVICE\$service"
$command = '"{0}" "{1}" serve' -f $dotnet, $gateway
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

& $dotnet $gateway init
if ($LASTEXITCODE -ne 0) { throw 'Инициализация Gateway завершилась ошибкой.' }
Start-Service -Name $service
Get-Service -Name $service
& $dotnet $gateway direction status
```

Для установки только с WSS уберите `BLOCKPOST_DIRECT_CONFIG` из параметров. Для исходящих туннелей добавьте `BLOCKPOST_OUTBOUND_CONFIG` с абсолютным путём к настройкам CONNECT. Используйте [общий пример](../deploy/gateway/outbound.json.example) и замените пути Linux на абсолютные пути Windows, включая путь к `introductionFile`, если оно используется.

В Windows Firewall откройте нужные порты для адресов партнёров. В примерах используются TCP 443 для WSS, UDP 443 для QUIC и TCP 8444 для прямого TLS/TCP. Стандартный HTTPS-запрос к входу WSS получает `403`. При перезапуске службы настройки направлений сохраняются. Команды `direction incoming|outgoing on|off` выполняйте локально в PowerShell с повышенными правами.

## Настроить знакомство по mTLS

В `listeners.json` укажите отдельный `learningAddress`, например `0.0.0.0:4443`, и `learningCaFile` с сертификатами УЦ партнёров в PEM. Настройте `introductionFile` у исходящих маршрутов и установите доверие к HTTPS-сертификатам партнёров в хранилище сертификатов компьютера. Сервис открывает вход знакомства только для клиентских сертификатов настроенного УЦ. Настройки маршрутов и команды `learning` работают так же, как при установке на Unix. [Обучение и CONNECT](DEPLOY.md#gateway-learning)

```powershell
Restart-Service -Name $service
& $dotnet $gateway learning enable 2h
& $dotnet $gateway learning status
```
