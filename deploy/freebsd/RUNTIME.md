# .NET и ASP.NET Core 10.0.16 для BlockPost на FreeBSD

Штатный FreeBSD-установщик BlockPost сам выбирает рантаймы и подготавливает отдельный каталог для службы. Для установки только рантаймов запустите скрипт из распакованного архива BlockPost и укажите новый абсолютный префикс.

```sh
sh deploy/freebsd/install-runtime.sh /usr/local/libexec/blockpost-dotnet-10.0.16
```

Для скачивания нужен `curl`. Скрипт проверяет закреплённые SHA‑256 каждого архива и наличие обоих рантаймов в распакованном каталоге. При успехе путь к исполняемому файлу заканчивается на `/runtime/dotnet`.

| Система | Файлы из общего релиза |
|---|---|
| FreeBSD 14.5 i386 | `dotnet-runtime-10.0.16-freebsd-14.5-p5-i386.tar.gz` и `aspnetcore-runtime-10.0.16-freebsd-14-i386.tar.gz` |
| FreeBSD 15.1 x64 | `dotnet-and-aspnetcore-runtime-10.0.16-freebsd-x64.tar.gz` |
| FreeBSD 15.1 ARM64 | `dotnet-and-aspnetcore-runtime-10.0.16-freebsd-arm64.tar.gz` |

Для офлайн-установки скачайте нужные файлы и передайте их каталог. [Релиз рантаймов .NET 10.0.16](https://github.com/kdenv2604/runtime/releases/tag/freebsd-v10.0.16)

```sh
sh deploy/freebsd/install-runtime.sh /usr/local/libexec/blockpost-dotnet-10.0.16 \
    --from-directory /path/to/archives
```

При ручной установке рантаймов установите зависимости через `pkg install icu krb5 libinotify libunwind`. Установщик BlockPost также подготавливает SQLite и средства проверки подписи. [Установка BlockPost](../../docs/FREEBSD.md)
