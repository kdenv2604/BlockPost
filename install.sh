#!/bin/sh
set -eu
umask 022

fail() {
    printf 'BlockPost installer: %s\n' "$*" >&2
    exit 1
}

if [ "${1:-}" = --help ]; then
    printf '%s\n' 'Usage: sudo sh install.sh [version]' \
        'Prepare a fresh BlockPost Gateway installation on Linux with systemd. The default is 1.3.0.'
    exit 0
fi
[ "$#" -le 1 ] || fail 'expected at most one release version'
version=${1:-1.3.0}
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || fail 'use a release version such as 1.3.0'
[ "$(uname -s)" = Linux ] || fail 'this installer targets Linux'
case $(uname -m) in
    x86_64) arch=x64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) fail 'this installer supports Linux x64 and ARM64' ;;
esac
[ "$(id -u)" -eq 0 ] || fail 'run the installer with sudo'

service_user=blockpost-gateway
app_dir=/opt/blockpost-gateway
config_dir=/etc/blockpost-gateway
systemd_dir=/etc/systemd/system
for dir in /opt /etc "$systemd_dir"; do
    [ -d "$dir" ] && [ "$(readlink -f -- "$dir")" = "$dir" ] &&
        [ "$(stat -c '%u' -- "$dir")" = 0 ] || fail "unsafe installation directory $dir"
    mode=$(stat -c '%a' -- "$dir")
    [ "$((0$mode & 022))" -eq 0 ] || fail "installation directory is writable by other users: $dir"
done
for path in "$app_dir" "$config_dir" "$systemd_dir/blockpost-gateway.service" "$systemd_dir/blockpost-gateway-init.service"; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || fail "existing installation files at $path; use the deployment guide to upgrade"
done

sqlite=$(ldconfig -p | awk '$1 == "libsqlite3.so.0" && !path {path = $NF} END {print path}')
[ -n "$sqlite" ] && [ -f "$sqlite" ] || fail 'install the SQLite shared library first'
sqlite=$(readlink -f -- "$sqlite")
case $sqlite in
    /*[!a-zA-Z0-9_./-]*) fail 'unsupported SQLite library path' ;;
esac

stage=$(mktemp -d -- /opt/.blockpost-install.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
archive="BlockPost-Gateway-Post-Quantum-$version-linux-$arch.tar.gz"
release_url="https://github.com/kdenv2604/BlockPost-Post-Quantum/releases/download/v$version"
for file in "$archive" "$archive.sha256"; do
    curl --fail --silent --show-error --location --retry 2 --connect-timeout 10 --max-time 120 \
        --proto '=https' --proto-redir '=https' --output "$stage/$file" "$release_url/$file"
done
read -r digest filename extra < "$stage/$archive.sha256"
[ "$filename" = "$archive" ] && [ -z "$extra" ] &&
    printf '%s\n' "$digest" | grep -Eq '^[0-9a-f]{64}$' || fail 'unexpected release checksum format'
(cd "$stage" && printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --strict -) || fail 'release checksum mismatch'

mkdir -- "$stage/release"
tar -xzf "$stage/$archive" -C "$stage/release" --no-same-owner --no-same-permissions
release="$stage/release"
[ -z "$(find "$release" -type l -print -quit)" ] || fail 'unexpected symbolic link in release'
[ -f "$release/app/BlockPost.Gateway.dll" ] &&
    [ -x "$release/app/quic/linux-$arch/BlockPost.Quic" ] &&
    [ -f "$release/deploy/gateway/exchange.json.example" ] || fail 'release is missing gateway files'
for unit in blockpost-gateway-init.service blockpost-gateway.service; do
    [ -f "$release/deploy/gateway/systemd/$unit" ] || fail "release is missing $unit"
done

sed -E 's#^( *"sqliteLibrary": ).*,$#\1"'"$sqlite"'",#' \
    "$release/deploy/gateway/exchange.json.example" > "$stage/exchange.json"
grep -Fq '"sqliteLibrary": "'"$sqlite"'",' "$stage/exchange.json" || fail 'release has an unexpected SQLite setting'
printf '[]\n' > "$stage/trust.json"

if ! id "$service_user" >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$service_user"
fi
[ "$(id -u "$service_user")" -ne 0 ] && [ "$(id -gn "$service_user")" = "$service_user" ] ||
    fail 'the existing service account does not match the Gateway unit'

install -d -m 0750 -o root -g "$service_user" "$config_dir"
install -m 0640 -o root -g "$service_user" "$stage/exchange.json" "$config_dir/exchange.json"
install -m 0400 -o "$service_user" -g "$service_user" "$stage/trust.json" "$config_dir/trust.json"
for unit in blockpost-gateway-init.service blockpost-gateway.service; do
    install -m 0644 "$release/deploy/gateway/systemd/$unit" "$systemd_dir/$unit"
done
chmod 0755 "$release/app"
mv -T -- "$release/app" "$app_dir"

printf '%s\n' "BlockPost Gateway Post-Quantum $version files installed." \
    'Configure the route and trusted peers, then initialize the vault and configure the transport before starting the service.' \
    'https://github.com/kdenv2604/BlockPost-Post-Quantum/blob/main/docs/DEPLOY.md'
