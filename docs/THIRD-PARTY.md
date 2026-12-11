# Компоненты BlockPost Quantum-Safe Gateway 4.0.0 и их лицензии

Лицензия MIT применяется к оригинальному коду BlockPost. У перечисленных ниже заимствований сохраняются собственные лицензии. Уведомления для копирования вместе со сборкой находятся в файле поставки Gateway. [Уведомления Gateway](../licenses/GATEWAY-THIRD-PARTY-NOTICES.txt)

## Код в репозитории

| Компонент | Состав и назначение | Лицензия |
| --- | --- | --- |
| RU-SAR TpmExchange | Из `Jose.cs` и `Wire.cs` адаптирована обвязка JOSE в `CompactJose.cs`. Из `Sqlite.cs` адаптирована управляемая обвязка нативной SQLite. Отпечатки исходных файлов указаны рядом с кодом. | Apache-2.0. Copyright 2026 the RU-SAR contributors. [Лицензия](../licenses/APACHE-2.0.txt), [исходный проект](https://github.com/kdenv2604/RU-SAR). |

## Среда исполнения и развёртывание

| Компонент | Применение | Лицензия |
| --- | --- | --- |
| .NET и ASP.NET Core 10.0.16 или новее | Среда исполнения и стандартные библиотеки криптографии и JSON. Библиотека BlockPost подключает `Microsoft.AspNetCore.App` через `FrameworkReference`. | MIT для исходных проектов. При распространении самой среды приложите `LICENSE` и `ThirdPartyNotices` из конкретной сборки. [Лицензия .NET](https://github.com/dotnet/runtime/blob/main/LICENSE.TXT), [лицензия ASP.NET Core](https://github.com/dotnet/aspnetcore/blob/main/LICENSE.txt). |
| Microsoft.Extensions.Hosting.WindowsServices и System.ServiceProcess.ServiceController 10.0.16 | Пакеты .NET, которые распространяются с Gateway и позволяют работать в роли службы Windows. | MIT. [Лицензия и уведомления](../licenses/dotnet/10.0.16/). |
| SQLite | Архивы FreeBSD содержат SQLite 3.55.0 с `SQLITE_THREADSAFE=1`. На Windows, Linux и macOS используется библиотека хоста. | Public domain. [Условия SQLite](https://www.sqlite.org/copyright.html). |
| systemd | Установленный на хосте менеджер служб. Пример развёртывания использует его для запуска Gateway и передачи системных credentials. | Преимущественно LGPL-2.1-or-later. [Лицензии systemd](https://github.com/systemd/systemd/blob/main/LICENSES/README.md). |
| OpenSSL 4.1.1 | Статически подключён к нативному `BlockPost.Quic` для QUIC, WSS, TLS/TCP и внутреннего TLS в Gateway 4.0.0. | Apache-2.0. [Лицензия OpenSSL](../licenses/OpenSSL/4.1.1/LICENSE.txt), [проверка исходников](../tools/blockpost-tls/OPENSSL-SOURCE.md). |

Архив Gateway включает уведомления для распространяемых бинарных компонентов. Для JWS, JWE и алгоритмов JOSE использованы спецификации [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html), [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html) и [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html).
