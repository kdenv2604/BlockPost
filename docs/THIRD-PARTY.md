# Компоненты BlockPost и их лицензии

Лицензия MIT применяется к оригинальному коду BlockPost. У перечисленных ниже заимствований сохраняются собственные лицензии. Уведомления для копирования вместе с исходниками или сборкой находятся в [каталоге лицензий](../licenses/THIRD-PARTY-NOTICES.txt).

## Код в репозитории

| Компонент | Состав и назначение | Лицензия |
| --- | --- | --- |
| kcp2k, ревизия `66efda6686f649838d42f078fbaabf56ac449de4` | Пять файлов C#-ядра используются в UDP/KCP-транспорте серверного проекта. В `Kcp.cs` добавлен учёт фактической передачи пакета сокету. | MIT. [Ревизия upstream](https://github.com/MirrorNetworking/kcp2k/commit/66efda6686f649838d42f078fbaabf56ac449de4), [лицензия порта](../src/BlockPost.Server/Exchange/Udp/ThirdParty/Kcp2k/LICENSE), [описание изменений](../src/BlockPost.Server/Exchange/Udp/ThirdParty/Kcp2k/UPSTREAM.md). |
| KCP 1.7 | Исходный протокол и C-реализация, на которых основан порт kcp2k. | MIT. [Лицензия оригинала](../src/BlockPost.Server/Exchange/Udp/ThirdParty/Kcp2k/LICENSE-KCP-ORIGINAL), [KCP 1.7](https://github.com/skywind3000/kcp/tree/1.7). |
| RU-SAR TpmExchange | Из `Jose.cs` и `Wire.cs` адаптирована обвязка JOSE в `CompactJose.cs`. Из `Sqlite.cs` адаптирована управляемая обвязка нативной SQLite. Отпечатки исходных файлов указаны рядом с кодом. | Apache-2.0. Copyright 2026 the RU-SAR contributors. [Лицензия](../licenses/APACHE-2.0.txt), [исходный проект](https://github.com/kdenv2604/RU-SAR). |
| RU-SAR Go TLS | Помощник исходящих TLS-соединений на Windows для прежнего серверного профиля. Адаптированы `tools/RuSar.GoTls/main.go` и `src/GoTls.Transport/GoTlsHttpHandler.cs`. Файл `GoTls.Transport.targets` сохранён из RU-SAR. | Apache-2.0. Copyright 2026 the RU-SAR contributors. [Исходники помощника в RU-SAR](https://github.com/kdenv2604/RU-SAR/tree/b3c0b455d48f2d9265c37e8cbd3e901bc4fa5326/tools/RuSar.GoTls), [лицензия](../licenses/APACHE-2.0.txt). |

## Среда исполнения и развёртывание

| Компонент | Применение | Лицензия |
| --- | --- | --- |
| .NET и ASP.NET Core 10.0.16 или новее | Среда исполнения и стандартные библиотеки криптографии и JSON. Библиотека BlockPost подключает `Microsoft.AspNetCore.App` через `FrameworkReference`. | MIT для исходных проектов. При распространении самой среды приложите `LICENSE` и `ThirdPartyNotices` из конкретной сборки. [Лицензия .NET](https://github.com/dotnet/runtime/blob/main/LICENSE.TXT), [лицензия ASP.NET Core](https://github.com/dotnet/aspnetcore/blob/main/LICENSE.txt). |
| Microsoft.Extensions.Hosting.WindowsServices и System.ServiceProcess.ServiceController 10.0.16 | Пакеты .NET, которые распространяются с Gateway и позволяют работать в роли службы Windows. | MIT. [Лицензия и уведомления](../licenses/dotnet/10.0.16/). |
| SQLite | Нативная библиотека хоста для локального состояния и защиты от повторов. В конфигурации указывается путь к библиотеке. | Public domain. [Условия SQLite](https://sqlite.org/copyright.html). |
| nginx | Обратный прокси в примерах развёртывания прежнего серверного профиля. | BSD-2-Clause для ядра nginx. [Лицензия nginx](https://nginx.org/LICENSE). |
| systemd | Установленный на хосте менеджер служб. Пример развёртывания использует его для запуска Gateway и передачи системных credentials. | Преимущественно LGPL-2.1-or-later. [Лицензии systemd](https://github.com/systemd/systemd/blob/main/LICENSES/README.md). |
| Go 1.26.4 | Собирает `RuSar.GoTls.exe` для прежнего серверного профиля. В него входят стандартная библиотека и код из `golang.org/x/crypto` (`v0.46.1-0.20251210140736-7dacc380ba00`), `golang.org/x/net` (`v0.47.1-0.20260417193450-705de46f8788`) и на x64 `golang.org/x/sys` (`v0.39.0`). | BSD-3-Clause. Сборка прикладывает оригинальные `LICENSE` и `PATENTS` для этих компонентов. [Go 1.26.4](https://github.com/golang/go/tree/go1.26.4), [лицензии и патентные уведомления](../licenses/Go/1.26.4/). |
| Go 1.27.4 | Версия Go для legacy `BlockPost.Quic` из прежних выпусков Gateway; этот помощник не входит в Gateway 4.0.0. В нём использовались стандартная библиотека и код `golang.org/x/crypto` v0.54.0, `golang.org/x/net` v0.56.0 и `golang.org/x/sys` v0.47.0. | BSD-3-Clause. [Go 1.27.4](https://github.com/golang/go/tree/go1.27.4), [лицензии и патентные уведомления](../licenses/Go/1.27.4/). |
| quic-go 0.65.0 | Реализация QUIC в legacy Go-помощнике прежних выпусков Gateway; в Gateway 4.0.0 QUIC реализован нативным помощником на OpenSSL. | MIT. [quic-go](https://github.com/quic-go/quic-go/tree/v0.65.0), [лицензия quic-go](../licenses/quic-go/0.65.0/LICENSE). |
| OpenSSL 4.1.1 | Статически подключён к нативному `BlockPost.Quic` для QUIC, WSS, TLS/TCP и внутреннего TLS в Gateway 4.0.0. | Apache-2.0. [Лицензия OpenSSL](../licenses/OpenSSL/4.1.1/LICENSE.txt), [проверка исходников](../tools/blockpost-tls/OPENSSL-SOURCE.md). |

Архив Gateway включает уведомления для распространяемых бинарных компонентов. Для JWS, JWE и алгоритмов JOSE использованы спецификации [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html), [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html) и [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html).
