#!/bin/sh
# Shared checks for the installer and the offline signing script.

release_require_openssl() {
    release_openssl_version=$(openssl version) || fail 'OpenSSL 3.5 or later is required'
    printf '%s\n' "$release_openssl_version" | LC_ALL=C awk '
        $1 == "OpenSSL" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ {
            split($2, version, /[.]/)
            supported = version[1] > 3 || (version[1] == 3 && version[2] >= 5)
        }
        END { exit !supported }
    ' || fail 'OpenSSL 3.5 or later is required'
}

release_prepare_public_keys() (
    public_dir=$1
    scratch=$2
    [ -d "$public_dir" ] && [ ! -L "$public_dir" ] ||
        fail 'use release-keys from a trusted local copy of the repository'
    for scheme in slhdsa-shake-256s mldsa87; do
        key="$public_dir/$scheme.pub"
        der="$scratch/$scheme.der"
        [ -f "$key" ] && [ ! -L "$key" ] &&
            IFS= read -r pem_header < "$key" &&
            [ "$pem_header" = '-----BEGIN PUBLIC KEY-----' ] ||
            fail "missing or invalid trusted public key: $key"
        openssl pkey -pubin -in "$key" -pubcheck -noout >/dev/null &&
            openssl pkey -pubin -in "$key" -pubout -outform DER -out "$der" ||
            fail "cannot read trusted public key: $key"

        # Check the canonical SPKI header: algorithm OID, absent parameters,
        # and public key length. Do not rely on provider display names.
        case $scheme in
            slhdsa-shake-256s)
                size=82
                header_size=18
                header=3050300b060960864801650304031e034100
                ;;
            mldsa87)
                size=2614
                header_size=22
                header=30820a32300b060960864801650304031303820a2100
                ;;
        esac
        [ "$(wc -c < "$der")" -eq "$size" ] &&
            [ "$(od -An -tx1 -N "$header_size" "$der" | tr -d '[:space:]')" = "$header" ] ||
            fail "unexpected algorithm in trusted public key: $key"
    done
)

# Require a canonical sum list of unique basenames. Only print the requested
# digest when the complete signed manifest has passed validation.
release_manifest_digest() (
    LC_ALL=C awk -v target="${2:-}" '
        {
            sum = substr($0, 1, 96)
            name = substr($0, 99)
            if (length(sum) != 96 || sum !~ /^[0-9a-f]+$/ || substr($0, 97, 2) != "  " ||
                name !~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ || seen[name]++) {
                invalid = 1
                exit 1
            }
            if (name == target)
                digest = sum
        }
        END {
            if (invalid || NR == 0 || (target != "" && digest == ""))
                exit 1
            if (target != "")
                print digest
        }
    ' "$1"
)

release_verify_signatures() (
    scratch=$1
    for scheme in slhdsa-shake-256s mldsa87; do
        case $scheme in
            slhdsa-shake-256s) signature_size=29792 ;;
            mldsa87) signature_size=4627 ;;
        esac
        signature="$scratch/SHA384SUMS.$scheme.sig"
        [ -f "$signature" ] && [ "$(wc -c < "$signature")" -eq "$signature_size" ] ||
            fail "missing or invalid SHA384SUMS signature: $scheme"
        openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$scratch/$scheme.der" \
            -in "$scratch/SHA384SUMS" -sigfile "$signature" >/dev/null ||
            fail "SHA384SUMS signature verification failed: $scheme"
    done
)
