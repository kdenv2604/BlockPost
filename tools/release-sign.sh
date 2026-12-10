#!/bin/sh
set -eu
umask 077

fail() {
    printf 'BlockPost release signer: %s\n' "$*" >&2
    exit 1
}

if [ "${1:-}" = --help ]; then
    printf '%s\n' 'Usage: sh tools/release-sign.sh SHA384SUMS <slhdsa-private.pem> <mldsa87-private.pem>' \
        'Use offline with the two existing private keys that match release-keys in this trusted checkout.'
    exit 0
fi
[ "$#" -eq 3 ] || fail 'expected a SHA384SUMS manifest and two existing private key paths'

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P) || fail 'cannot find the script directory'
. "$script_dir/release-verification.sh"
release_require_openssl

[ "${1##*/}" = SHA384SUMS ] && [ -f "$1" ] && [ ! -L "$1" ] ||
    fail 'expected a regular file named SHA384SUMS'
manifest_dir=$(CDPATH= cd -- "$(dirname -- "$1")" && pwd -P) || fail 'cannot find the manifest directory'
manifest="$manifest_dir/SHA384SUMS"
slh_key=$2
ml_key=$3
[ -f "$slh_key" ] && [ -f "$ml_key" ] || fail 'both private keys must already exist'
slh_signature=SHA384SUMS.slhdsa-shake-256s.sig
ml_signature=SHA384SUMS.mldsa87.sig
for signature in "$slh_signature" "$ml_signature"; do
    [ ! -e "$manifest_dir/$signature" ] && [ ! -L "$manifest_dir/$signature" ] ||
        fail "signature already exists: $signature"
done

stage=$(mktemp -d "$manifest_dir/.blockpost-sign.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
release_prepare_public_keys "$script_dir/../release-keys" "$stage"
cp -- "$manifest" "$stage/SHA384SUMS"
release_manifest_digest "$stage/SHA384SUMS" || fail 'invalid SHA384SUMS format'

sign_manifest() (
    scheme=$1
    private_key=$2
    # Derive only the public SPKI and compare it with the maintainer's pinned
    # key before signing. Both private keys stay in their original files.
    openssl pkey -in "$private_key" -pubout -outform DER -out "$stage/derived.der" ||
        fail "cannot read existing signing key: $scheme"
    cmp -s "$stage/$scheme.der" "$stage/derived.der" ||
        fail "private signing key does not match the trusted public key: $scheme"
    openssl pkeyutl -sign -rawin -inkey "$private_key" -in "$stage/SHA384SUMS" \
        -out "$stage/SHA384SUMS.$scheme.sig" || fail "unable to sign SHA384SUMS: $scheme"
)
sign_manifest slhdsa-shake-256s "$slh_key"
sign_manifest mldsa87 "$ml_key"
release_verify_signatures "$stage"
cmp -s "$manifest" "$stage/SHA384SUMS" || fail 'SHA384SUMS changed while signing'

# The private staging directory is on the same filesystem. Hardlinks publish
# the protected files without overwriting existing signatures.
ln -- "$stage/$slh_signature" "$manifest_dir/" || fail 'cannot save the SLH-DSA signature'
if ! ln -- "$stage/$ml_signature" "$manifest_dir/"; then
    rm -f -- "$manifest_dir/$slh_signature"
    fail 'cannot save the ML-DSA signature'
fi
printf '%s\n' 'Both SHA384SUMS signatures are ready.'
