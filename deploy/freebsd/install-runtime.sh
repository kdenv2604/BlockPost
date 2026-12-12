#!/bin/sh
set -eu
umask 077

usage() {
    printf '%s\n' 'Usage: sh install-runtime.sh /absolute/new-prefix [--from-directory /directory/with/archives]'
}

fail() {
    printf 'BlockPost runtime installer: %s\n' "$*" >&2
    exit 1
}

if [ "$#" -eq 1 ] && [ "$1" = --help ]; then
    usage
    exit 0
fi
case "$#" in
    1) source_directory= ;;
    3)
        [ "$2" = --from-directory ] && [ -n "$3" ] || fail 'Expected --from-directory and an archive directory.'
        source_directory=$3
        ;;
    *) usage >&2; exit 1 ;;
esac

[ "$(uname -s)" = FreeBSD ] || fail 'This installer requires FreeBSD.'
architecture=$(uname -m)
userland=$(freebsd-version -u)
bits=$(getconf LONG_BIT)
version=10.0.16
tag=freebsd-v10.0.16
base_url=https://github.com/kdenv2604/runtime/releases/download/$tag
aspnet=
case "$architecture:$bits:$userland" in
    i386:32:14.5-RELEASE*)
        core=dotnet-runtime-$version-freebsd-14.5-p5-i386.tar.gz
        core_sha=3779abe3cbc9584eb4e0327a7f9a206193014bf4192c800a3fa11500739939c2
        aspnet=aspnetcore-runtime-$version-freebsd-14-i386.tar.gz
        aspnet_sha=4f34540606c0ce07598cecdbd9d2fbe49e2a06859e206531febaf22d7147a2f0
        ;;
    amd64:64:15.1-RELEASE*)
        core=dotnet-and-aspnetcore-runtime-$version-freebsd-x64-r2.tar.gz
        core_sha=d56f3bbe12c328a88b16d2fca701174af92d1da30e255f0ec8c4f832b3aec428
        ;;
    arm64:64:15.1-RELEASE*|aarch64:64:15.1-RELEASE*)
        core=dotnet-and-aspnetcore-runtime-$version-freebsd-arm64-r2.tar.gz
        core_sha=bb2b654f3ae0197e0de66446762521ff4891f6b2745334c53fd624d18d8168f1
        ;;
    *) fail "No verified runtime bundle for FreeBSD $userland $architecture ($bits-bit)." ;;
esac

case "$1" in /*) ;; *) fail 'Use an absolute installation prefix.' ;; esac
name=${1##*/}
case "$name" in ''|.|..) fail 'Choose a new directory as the installation prefix.' ;; esac
parent=${1%/*}
parent=$(cd -P "${parent:-/}" && pwd -P) || fail 'The parent of the installation prefix must exist.'
prefix=${parent%/}/$name
if [ -e "$prefix" ] || [ -L "$prefix" ]; then
    fail "The installation prefix already exists: $prefix"
fi

owner=$(stat -f '%u' "$parent")
mode=$(stat -f '%Lp' "$parent")
[ "$owner" = "$(id -u)" ] && [ "$((0$mode & 022))" -eq 0 ] ||
    fail 'The parent must be owned by the installer account and unwritable by group and others.'

if [ -n "$source_directory" ]; then
    case "$source_directory" in /*) ;; *) source_directory=./$source_directory ;; esac
    source_directory=$(cd -P "$source_directory" && pwd -P) || fail 'The archive directory must exist.'
else
    command -v curl >/dev/null 2>&1 || fail 'HTTPS mode requires curl. Use --from-directory with downloaded archives instead.'
fi

work=$(mktemp -d "${parent%/}/.blockpost-runtime.XXXXXXXX")
reservation=

cleanup() {
    # A failed publication can remove only the empty prefix reserved by this process.
    if [ -n "$reservation" ] && [ ! -L "$prefix" ] &&
        [ "$(stat -f '%d:%i' "$prefix" 2>/dev/null || :)" = "$reservation" ]; then
        rmdir "$prefix" 2>/dev/null || :
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

prepare_archive() {
    archive=$1
    expected=$2
    destination=$work/$archive
    if [ -n "$source_directory" ]; then
        [ -f "$source_directory/$archive" ] || fail "Archive not found: $archive"
        cp "$source_directory/$archive" "$destination"
    else
        curl --disable --fail --silent --show-error --location --retry 2 --connect-timeout 10 --max-time 300 \
            --proto '=https' --proto-redir '=https' --output "$destination" "$base_url/$archive" ||
            fail "HTTPS download failed: $archive"
    fi
    [ "$(sha256 -q "$destination")" = "$expected" ] || fail "SHA-256 mismatch: $archive"
}

prepare_archive "$core" "$core_sha"
if [ -n "$aspnet" ]; then
    prepare_archive "$aspnet" "$aspnet_sha"
fi

runtime=$work/runtime
mkdir -m 0755 "$runtime"
(
    umask 022
    tar -xf "$work/$core" -C "$runtime" --no-same-owner --no-same-permissions || exit 1
    if [ -n "$aspnet" ]; then
        tar -xf "$work/$aspnet" -C "$runtime" --no-same-owner --no-same-permissions || exit 1
    fi
    # Архивы сохраняют права стенда. Службе нужен доступ к общему рантайму.
    chmod -R a+rX "$runtime"
) || fail 'Unable to unpack the verified runtimes.'
[ -x "$runtime/dotnet" ] || fail 'The verified archives did not install a dotnet executable.'
runtimes=$(
    unset DOTNET_ReadyToRun COMPlus_ReadyToRun DOTNET_STARTUP_HOOKS DOTNET_ADDITIONAL_DEPS DOTNET_SHARED_STORE
    DOTNET_ROOT="$runtime" DOTNET_ROOT_X86="$runtime" DOTNET_ROOT_X64="$runtime" DOTNET_ROOT_ARM64="$runtime" \
        DOTNET_MULTILEVEL_LOOKUP=0 "$runtime/dotnet" --list-runtimes
) || fail 'dotnet --list-runtimes failed. Check FreeBSD ABI and runtime libraries.'
for framework in Microsoft.NETCore.App Microsoft.AspNetCore.App; do
    printf '%s\n' "$runtimes" | grep -Fxq "$framework $version [$runtime/shared/$framework]" ||
        fail "The staged installation did not report $framework $version."
done

# Claim the directory exclusively after verification. Both paths are on one filesystem.
mkdir -m 0700 "$prefix" || fail "Cannot reserve a new installation prefix: $prefix"
reservation=$(stat -f '%d:%i' "$prefix")
chmod 0755 "$prefix"
mv "$runtime" "$prefix/runtime"
reservation=
printf 'Installed .NET and ASP.NET Core %s.\nDOTNET_ROOT=%s/runtime\n' "$version" "$prefix"
