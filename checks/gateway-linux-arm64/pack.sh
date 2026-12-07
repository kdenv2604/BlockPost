#!/bin/sh
set -eu
umask 022

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

[ "$#" -eq 3 ] || fail 'Usage: pack.sh <version> <prebuilt-directory> <fresh-absolute-output-directory>'
version=$1
build=$2
output=$3
case "$output" in /*) ;; *) fail 'Output path must be absolute.' ;; esac
[ ! -e "$output" ] && [ ! -L "$output" ] || fail 'The output directory must be new.'
[ "$(uname -s):$(uname -m)" = 'Linux:aarch64' ] || fail 'The package must be tested on native Linux ARM64.'

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/blockpost-arm64.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
checks="$repo/checks/gateway-quickstart"
python3 "$checks/package.py" "$version" "$build" "$work/assets" --platform linux-arm64

asset="BlockPost-Gateway-Post-Quantum-$version-linux-arm64.tar.gz"
(
    cd "$work/assets"
    sha256sum --strict --check "$asset.sha256"
)
mkdir -- "$work/check"
tar -xzf "$work/assets/$asset" -C "$work/check"
application="$work/check/app/BlockPost.Gateway.dll"
helper="$work/check/app/quic/linux-arm64/BlockPost.Quic"
test "$(stat -c %a -- "$helper")" = 755
sqlite=$(ldconfig -p | awk '$1 == "libsqlite3.so.0" {print $NF; exit}')
[ -n "$sqlite" ] && [ -r "$sqlite" ] || fail 'A native ARM64 SQLite shared library is required.'
sqlite=$(realpath -e -- "$sqlite")
dotnet=$(command -v dotnet)
test "$("$dotnet" "$application" --version)" = "$version"
python3 -u "$checks/run.py" "$application" "$sqlite" --dotnet "$dotnet" --helper "$helper"
python3 -u "$checks/run.py" "$application" "$sqlite" --dotnet "$dotnet" --helper "$helper" --wss
python3 -u "$checks/run.py" "$application" "$sqlite" --dotnet "$dotnet" --helper "$helper" --quic

mkdir -- "$output"
install -m 0644 "$work/assets/$asset" "$work/assets/$asset.sha256" "$output/"
