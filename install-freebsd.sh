#!/bin/sh
set -eu
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

fail() {
    printf 'BlockPost FreeBSD installer: %s\n' "$*" >&2
    exit 1
}

if [ "${1:-}" = --help ]; then
    printf '%s\n' 'Usage: sh install-freebsd.sh 4.0.0 [--from-directory /path/to/archives]' \
        'Use this script and release-keys/ from a trusted checkout. Run as root.' \
        'A fresh installation prepares the service. Configure routes before enabling it.'
    exit 0
fi

source_directory=
case "$#" in
    1) ;;
    3)
        [ "$2" = --from-directory ] || fail 'expected --from-directory and an archive directory'
        source_directory=$(cd "$3" && pwd -P) || fail 'the archive directory is unavailable'
        ;;
    *) fail 'specify the exact BlockPost release version; see --help' ;;
esac
version=$1
printf '%s\n' "$version" | LC_ALL=C grep -Eq '^4\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' ||
    fail 'expected a release version in 4.x.y format'
[ "$(uname -s)" = FreeBSD ] || fail 'this installer targets FreeBSD'
abi="$(uname -m):$(getconf LONG_BIT):$(freebsd-version -u)"
case "$abi" in
    i386:32:14.5-RELEASE*) arch=i386 ;;
    amd64:64:15.1-RELEASE*) arch=x64 ;;
    arm64:64:15.1-RELEASE*|aarch64:64:15.1-RELEASE*) arch=arm64 ;;
    *) fail "no verified runtime for this FreeBSD userland: $abi" ;;
esac
[ "$(id -u)" -eq 0 ] || fail 'run the installer as root'
script_dir=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
. "$script_dir/tools/release-verification.sh"

app=/usr/local/libexec/blockpost-gateway
config=/usr/local/etc/blockpost-gateway
state=/var/db/blockpost-gateway
runtime_dir=/var/run/blockpost-gateway
service=/usr/local/etc/rc.d/blockpost_gateway
for parent in /usr/local /usr/local/libexec /usr/local/etc /usr/local/etc/rc.d /var/db /var/run; do
    if [ ! -e "$parent" ] && [ ! -L "$parent" ]; then
        mkdir -m 0755 "$parent"
    fi
    [ -d "$parent" ] && [ "$(realpath "$parent")" = "$parent" ] &&
        [ "$(stat -f '%u' "$parent")" -eq 0 ] || fail "unsafe installation directory: $parent"
    mode=$(stat -f '%Lp' "$parent")
    [ "$((0$mode & 022))" -eq 0 ] || fail "installation directory is writable by other users: $parent"
done
for path in "$app" "$config" "$state" "$runtime_dir" "$service"; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || fail "existing installation at $path; use the upgrade instructions"
done

if [ -z "$source_directory" ]; then
    ASSUME_ALWAYS_YES=yes /usr/sbin/pkg install -y curl ca_root_nss sqlite3 icu krb5 libinotify libunwind
    if ! (release_require_openssl) >/dev/null 2>&1; then
        ASSUME_ALWAYS_YES=yes /usr/sbin/pkg install -y openssl
    fi
fi
release_require_openssl
sqlite=$(realpath /usr/local/lib/libsqlite3.so.0) || fail 'install the SQLite shared library with pkg'
printf '%s\n' "$sqlite" | LC_ALL=C grep -Eq '^/usr/local/lib/[A-Za-z0-9._/-]+$' ||
    fail 'unexpected SQLite library path'
[ -f "$sqlite" ] || fail 'SQLite library is missing'
/usr/local/bin/sqlite3 -batch ':memory:' 'select sqlite_version();' |
    awk -F. 'NF == 3 && ($1 > 3 || ($1 == 3 && ($2 > 54 || ($2 == 54 && $3 >= 1)))) { supported=1 }
             END { exit !supported }' || fail 'SQLite 3.54.1 or later is required'
/usr/local/bin/sqlite3 -batch ':memory:' 'pragma compile_options;' |
    grep -Eq '^THREADSAFE=[12]$' || fail 'SQLite was built without mutex support'

stage=$(mktemp -d /usr/local/libexec/.blockpost-freebsd.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
trap 'exit 1' HUP INT TERM
archive="BlockPost-Quantum-Safe-Gateway-$version-freebsd-$arch.tar.gz"
release_url="https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/releases/download/v$version"
release_prepare_public_keys "$script_dir/release-keys" "$stage"

get_release_file() {
    if [ -n "$source_directory" ]; then
        [ -f "$source_directory/$1" ] || fail "missing release file: $1"
        cp "$source_directory/$1" "$stage/$1"
    else
        curl --disable --fail --silent --show-error --location --retry 2 --connect-timeout 10 --max-time 120 \
            --proto '=https' --proto-redir '=https' --output "$stage/$1" "$release_url/$1" ||
            fail "cannot download signed release file: $1"
    fi
}

for file in SHA384SUMS SHA384SUMS.slhdsa-shake-256s.sig SHA384SUMS.mldsa87.sig; do
    get_release_file "$file"
done
release_verify_signatures "$stage"
digest=$(release_manifest_digest "$stage/SHA384SUMS" "$archive") ||
    fail 'the signed manifest has no entry for the requested FreeBSD archive'
get_release_file "$archive"
[ "$(sha384 -q "$stage/$archive")" = "$digest" ] || fail 'release checksum mismatch'

release="$stage/release"
mkdir "$release"
tar -xf "$stage/$archive" -C "$release" --no-same-owner --no-same-permissions
[ -z "$(find "$release" -type l -print -quit)" ] || fail 'unexpected symbolic link in the release'
[ -f "$release/app/BlockPost.Gateway.dll" ] && [ -x "$release/app/quic/freebsd-$arch/BlockPost.Quic" ] ||
    fail 'the archive does not contain the native gateway'
freebsd="$release/deploy/freebsd"
for file in install-runtime.sh blockpost_gateway run-gateway.sh exchange.json.example trust.json.example \
    direct.json.example outbound.json.example; do
    [ -f "$freebsd/$file" ] || fail "the archive is missing $file"
done
if [ -n "$source_directory" ]; then
    sh "$freebsd/install-runtime.sh" "$stage/dotnet" --from-directory "$source_directory"
else
    sh "$freebsd/install-runtime.sh" "$stage/dotnet"
fi
mv "$stage/dotnet/runtime" "$release/app/dotnet"
reported=$(DOTNET_ROOT="$release/app/dotnet" "$release/app/dotnet/dotnet" \
    "$release/app/BlockPost.Gateway.dll" --version)
[ "$reported" = "$version" ] || fail "unexpected gateway version: $reported"

if ! pw groupshow blockpost >/dev/null 2>&1; then
    pw groupadd blockpost
fi
if ! id blockpost >/dev/null 2>&1; then
    pw useradd blockpost -g blockpost -d /nonexistent -s /usr/sbin/nologin
fi
[ "$(id -u blockpost)" -ne 0 ] && [ "$(id -gn blockpost)" = blockpost ] ||
    fail 'existing blockpost account does not match the service'

sed 's#"/usr/local/lib/libsqlite3.so.0"#"'"$sqlite"'"#' \
    "$freebsd/exchange.json.example" > "$stage/exchange.json"
grep -Fq '"sqliteLibrary": "'"$sqlite"'"' "$stage/exchange.json" || fail 'unexpected SQLite setting'
mkdir "$config" "$state" "$runtime_dir"
chgrp blockpost "$config"
chmod 0750 "$config"
chown blockpost:blockpost "$state" "$runtime_dir"
chmod 0700 "$state"
chmod 0750 "$runtime_dir"
install -m 0640 -o root -g blockpost "$stage/exchange.json" "$config/exchange.json"
install -m 0400 -o blockpost -g blockpost "$freebsd/trust.json.example" "$config/trust.json"
for file in direct.json.example outbound.json.example; do
    install -m 0640 -o root -g blockpost "$freebsd/$file" "$config/$file"
done

(umask 077; openssl rand -out "$stage/vault.key" 32)
install -m 0400 -o blockpost -g blockpost "$stage/vault.key" "$config/vault.key"
install -m 0755 "$freebsd/run-gateway.sh" "$release/app/run-gateway.sh"
mv "$release/app" "$app"
su -m blockpost -c "$app/run-gateway.sh init"
install -m 0755 "$freebsd/blockpost_gateway" "$service"

printf '%s\n' "BlockPost $version installed for FreeBSD $arch." \
    "Set up direct.json or outbound.json using the examples in $config." \
    'After configuring the routes and certificates, run:' \
    '  sysrc blockpost_gateway_enable=YES' \
    '  service blockpost_gateway start'
