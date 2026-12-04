# BlockPost

[![Build & Tests](https://github.com/kdenv2604/BlockPost/actions/workflows/build-and-test.yml/badge.svg?branch=main)](https://github.com/kdenv2604/BlockPost/actions/workflows/build-and-test.yml)

## Languages

[Русский](README.md) · [English](docs/readme/README.en.md) · [Deutsch](docs/readme/README.de.md) · [Français](docs/readme/README.fr.md) · [Қазақша](docs/readme/README.kk.md) · [Татарча](docs/readme/README.tt.md) · [Türkçe](docs/readme/README.tr.md)

## О проекте

BlockPost соединяет доверенные узлы по зашифрованным туннелям и открывает им только разрешённые маршруты. Gateway использует единый профиль подписанного TCP-туннеля поверх QUIC, WSS и TLS/TCP. Необязательный локальный CONNECT-прокси принимает запросы только к настроенным парам хост и порт и пробует включённые транспорты в порядке **QUIC → WSS → TLS/TCP**. Каждый принятый туннель ведёт к разрешённому локальному TCP-сервису. Обычный запрос в браузере получает страницу **BlockPost · 403 Forbidden**, которая учитывает светлую или тёмную тему системы.

```text
Приложение → локальный CONNECT → QUIC / WSS / TLS/TCP → удалённый Gateway → локальный TCP-сервис
```

## Попробовать в Docker

Из корня репозитория запустите два шлюза во внутренней сети Docker и проверьте запрос к демонстрационному сервису.

```sh
docker compose up --build --wait --wait-timeout 90
docker compose exec -T gateway-a /demo/check.sh
```

Ожидаемый ответ — `BlockPost demo OK`. Стенд использует временные ключи для демонстрации. [Как устроен стенд и как его остановить](demo/README.md)

## Скачать

Для запуска Gateway нужны ASP.NET Core Runtime 10 и SQLite 3.37 или новее с поддержкой мьютексов. В выпуск входят общий архив `.tar.gz` для Linux x64 и FreeBSD i386, отдельные `.tar.gz` для Linux x64, Linux ARM64, FreeBSD x64 и FreeBSD ARM64 и отдельные ZIP для Windows x64 и ARM64. У каждого архива есть файл `.sha256`. [Gateway 1.2.5 и SHA‑256](https://github.com/kdenv2604/BlockPost/releases/tag/v1.2.5)

Настройки Gateway, локального CONNECT, прямых входов и независимого управления направлениями описаны в руководстве по развёртыванию. Для BlockPost Server из исходников есть отдельная инструкция. [Развёртывание Gateway](docs/DEPLOY.md) · [Настройка Server](docs/SERVER.md)

Для первой установки Gateway на Linux x64 или ARM64 с systemd запустите `sudo sh install.sh` из корня репозитория. Установщик сверит архив с SHA-256 релиза и подготовит файлы, учётную запись службы и базовые настройки. После этого настройте маршрут, доверие и ключ хранилища по руководству по развёртыванию.

## Развёртывание

[Краткая инструкция для Gateway](docs/DEPLOY.md) включает конфигурации systemd и nginx, выпуск ключей, реестр доверия и проверку входа. На обоих узлах нужна синхронизация времени по NTP. Для `allowedClockSkewSeconds` рекомендуем 60 секунд. Подписанный срок действия запроса проверяется отдельно.

Закрытые ключи шлюза хранятся в SQLite в виде записей, зашифрованных AES-256-GCM. Ключ разблокировки хранится отдельно и передаётся службе как системный credential. Защита рассчитана на случай, когда доступна копия базы.

Перенести SSH за готовый туннель с проверкой нового входа и автоматическим откатом поможет [мастер переноса SSH](docs/SSH-CUTOVER.ru.md).

## Быстро добавить доверенные серверы

Администратор Gateway может открыть окно обучения на заданное время. Когда окно открыто на обоих шлюзах, первый CONNECT к настроенному назначению запускает знакомство. Администратор также может запустить знакомство командой `introduce`. По умолчанию обучение выключено. Для знакомства настройте отдельный HTTPS-вход с проверкой клиентских сертификатов доверенных шлюзов и задайте `BLOCKPOST_LEARNING_SOCKET=/run/blockpost-gateway/learning.sock`. Обычный WSS-вход использует свой сокет.

Определите функцию `gateway` из [инструкции развёртывания](docs/DEPLOY.md#gateway-learning). Она запускает команды с настройками и ключом хранилища службы. Там же приведены настройки HTTPS и пример файла `peer.json`.

1. На принимающем Gateway выполните `gateway learning enable 2h`, чтобы открыть окно на два часа. Команда `gateway learning status` покажет срок окончания.
2. На отправляющем Gateway выполните `gateway learning introduce /etc/blockpost-gateway/peer.json`. Для взаимного допуска повторите знакомство в обратную сторону.
3. Дождитесь окончания срока или закройте окно командой `gateway learning disable`. Ранее принятые узлы сохранят доступ к настроенному локальному TCP-маршруту.

## Сборка

Нужен .NET SDK 10. Для сборки на Windows нужен Go 1.26.4 в `PATH`. Для запуска серверов нужны ASP.NET Core Runtime 10 и установленная в системе SQLite.

```sh
dotnet build BlockPost.slnx -c Release
```

- `BlockPost` — библиотека протокола и хранилищ.
- `BlockPost.Gateway` принимает TCP-туннели через QUIC, WSS и TLS/TCP. При необходимости включите локальный CONNECT и знакомство доверенных узлов.
- `BlockPost.Server` — сервер с локальным администрированием и дополнительными режимами обмена.

В архивы входят настройки для каждой платформы и нативные помощники QUIC. [Linux](docs/DEPLOY.md) · [Linux ARM64](docs/LINUX-ARM64.md) · [FreeBSD](docs/FREEBSD.md) · [Windows](docs/WINDOWS.md)

## Лицензия

Код BlockPost выпускается под [MIT](LICENSE). У сторонних компонентов свои условия. Их происхождение, версии и лицензии указаны в [списке компонентов](docs/THIRD-PARTY.md).

[Модель угроз и приватный канал сообщений об уязвимостях](SECURITY.md) · [Профиль TCP-туннеля](docs/protocol.md)
