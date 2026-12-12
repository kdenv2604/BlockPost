#!/bin/sh
set -eu
umask 022

fail() {
    printf 'BlockPost Compose release: %s\n' "$*" >&2
    exit 1
}

. ./tools/release-verification.sh
release_require_openssl

case $(dpkg --print-architecture) in
    amd64) arch=x64 ;;
    arm64) arch=arm64 ;;
    *) fail 'the demo needs Linux x64 or ARM64' ;;
esac

version=4.0.0
base_url="https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/releases/download/v$version"
archive="BlockPost-Quantum-Safe-Gateway-$version-linux-$arch.tar.gz"
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 1' HUP INT TERM

download() {
    curl --disable --fail --silent --show-error --location --retry 2 --connect-timeout 10 --max-time 120 \
        --proto '=https' --proto-redir '=https' --output "$scratch/$1" "$base_url/$1" ||
        fail "cannot download signed release file: $1"
}

release_prepare_public_keys ./release-keys "$scratch"
for file in SHA384SUMS SHA384SUMS.slhdsa-shake-256s.sig SHA384SUMS.mldsa87.sig; do
    download "$file"
done
release_verify_signatures "$scratch"
digest=$(release_manifest_digest "$scratch/SHA384SUMS" "$archive") ||
    fail 'the signed manifest must contain exactly one entry for the requested archive'
download "$archive"
(cd "$scratch" && printf '%s  %s\n' "$digest" "$archive" | sha384sum --check --strict -) ||
    fail 'release checksum mismatch'

mkdir -- /verified
tar -xzf "$scratch/$archive" -C /verified --no-same-owner --no-same-permissions
[ -z "$(find /verified -type l -print -quit)" ] || fail 'unexpected symbolic link in release'
helper="/verified/app/quic/linux-$arch/BlockPost.Quic"
[ -f /verified/app/BlockPost.Gateway.dll ] && [ -f "$helper" ] && [ -x "$helper" ] ||
    fail 'release is missing gateway files'
# Use the same entrypoint path on both architectures without rebuilding the helper.
mv -- "$helper" /verified/app/BlockPost.Quic
