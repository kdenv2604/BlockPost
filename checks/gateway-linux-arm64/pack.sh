#!/bin/sh
set -eu
umask 022

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

[ "$#" -eq 1 ] || fail 'Usage: pack.sh <fresh-absolute-output-directory>'
output=$1
case "$output" in /*) ;; *) fail 'Output path must be absolute.' ;; esac
[ ! -e "$output" ] && [ ! -L "$output" ] || fail 'The output directory must be new.'
[ "$(uname -s):$(uname -m)" = 'Linux:aarch64' ] || fail 'The package must be tested on native Linux ARM64.'
[ "$(go env GOVERSION)" = 'go1.26.4' ] || fail 'Build with Go 1.26.4.'
: "${GITHUB_REPOSITORY:?Repository owner/name is required for the release download.}"

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd -P)
checks=$repo/checks/gateway-linux-arm64
# This tracked file contains release coordinates for the current repository.
. "$checks/release.env"
printf '%s\n' "$VERSION" | grep -Exq '[0-9]+\.[0-9]+\.[0-9]+' || fail 'Invalid Gateway version.'
printf '%s\n' "$BASE_SHA" | grep -Exq '[0-9a-f]{64}' || fail 'Invalid SHA-256 pin.'
printf '%s\n' "$BASE_TAG" | grep -Exq 'v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9]+)*' || fail 'Invalid source release tag.'
printf '%s\n' "$ARCHIVE_STEM" | grep -Exq 'BlockPost-Gateway-[A-Za-z0-9.-]+' || fail 'Invalid archive stem.'
package_name=BlockPost-Gateway-$VERSION
case "$ARCHIVE_STEM" in
    "$package_name"|"$package_name"-*) ;;
    *) fail 'The source archive stem differs from the Gateway version.' ;;
esac

work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/blockpost-arm64.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/base" "$work/stage" "$work/assets" "$work/check"
base=$ARCHIVE_STEM.tar.gz
asset=$ARCHIVE_STEM-linux-arm64.tar.gz
gh release download "$BASE_TAG" --repo "$GITHUB_REPOSITORY" --pattern "$base" --dir "$work/base"
unset GH_TOKEN GITHUB_TOKEN
(
    cd "$work/base"
    printf '%s  %s\n' "$BASE_SHA" "$base" | sha256sum --strict --check
)

extract_package() {
    python3 - "$1" "$2" <<'PY'
import sys
import tarfile
from pathlib import PurePosixPath

archive, destination = sys.argv[1:]
roots = {"app", "deploy", "docs", "licenses", "LICENSE", "README.md"}
with tarfile.open(archive, "r:gz") as tar:
    members = tar.getmembers()
    seen = set()
    for member in members:
        path = PurePosixPath(member.name)
        if (not path.parts or path.is_absolute() or path.parts[0] not in roots or ".." in path.parts or "\\" in member.name
                or path in seen or not (member.isdir() or member.isfile())):
            raise SystemExit(f"Invalid package entry: {member.name}")
        seen.add(path)
    if {path.parts[0] for path in seen} != roots:
        raise SystemExit("The archive does not have the expected flat Gateway layout.")
    tar.extractall(destination, members=members, filter="data")
PY
}

extract_package "$work/base/$base" "$work/stage"
prepared=$work/stage
[ -f "$prepared/app/BlockPost.Gateway.dll" ] && [ -d "$prepared/app/quic" ] || fail 'Unexpected source package layout.'
rm -rf -- "$prepared/app/quic"
mkdir -- "$prepared/app/quic" "$prepared/app/quic/linux-arm64"
(
    cd "$repo/tools/BlockPost.Quic"
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOTOOLCHAIN=local \
        go build -mod=readonly -trimpath -buildvcs=false -o "$work/BlockPost.Quic" .
)
install -m 0755 "$work/BlockPost.Quic" "$prepared/app/quic/linux-arm64/BlockPost.Quic"
install -m 0644 "$repo/README.md" "$prepared/README.md"
install -m 0644 "$repo/docs/DEPLOY.md" "$prepared/docs/DEPLOY.md"
install -m 0644 "$repo/docs/LINUX-ARM64.md" "$prepared/docs/LINUX-ARM64.md"
sqlite=$(ldconfig -p | awk '$1 == "libsqlite3.so.0" && $NF ~ /\/aarch64-linux-gnu\// {print $NF; exit}')
[ -n "$sqlite" ] && [ -r "$sqlite" ] || fail 'A native ARM64 SQLite shared library is required.'
sqlite=$(realpath -e -- "$sqlite")
python3 - "$prepared/deploy/gateway" "$sqlite" <<'PY'
import json
import sys
from pathlib import Path

directory = Path(sys.argv[1])
def replace_setting(name, key, old, new):
    path = directory / name
    contents = path.read_text(encoding="utf-8")
    previous = json.dumps(old)
    if json.loads(contents).get(key) != old or contents.count(previous) != 1:
        raise SystemExit(f"The sample {name} has an unexpected {key} value.")
    path.write_text(contents.replace(previous, json.dumps(new)), encoding="utf-8")

replace_setting("direct.json.example", "quicHelper", "/opt/blockpost-gateway/quic/linux-x64/BlockPost.Quic",
                "/opt/blockpost-gateway/quic/linux-arm64/BlockPost.Quic")
replace_setting("exchange.json.example", "sqliteLibrary", "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0.8.6", sys.argv[2])
PY

tar --sort=name --numeric-owner --owner=0 --group=0 -czf "$work/assets/$asset" -C "$prepared" \
    LICENSE README.md app deploy docs licenses
(
    cd "$work/assets"
    sha256sum -- "$asset" > "$asset.sha256"
    sha256sum --strict --check "$asset.sha256"
)
extract_package "$work/assets/$asset" "$work/check"
extracted=$work/check
helper=$extracted/app/quic/linux-arm64/BlockPost.Quic
test "$(stat -c %a -- "$helper")" = 755
if command -v readelf >/dev/null 2>&1; then
    LC_ALL=C readelf -h "$helper" | grep -Eq 'Machine:[[:space:]]+AArch64[[:space:]]*$' || fail 'The helper is not AArch64.'
fi
dotnet=$(command -v dotnet)
test "$("$dotnet" "$extracted/app/BlockPost.Gateway.dll" --version)" = "$VERSION"
python3 -u "$checks/gateway-pair.py" "$extracted" "$sqlite" "$dotnet"

# Only the two files from the tested archive are exposed to upload-artifact.
mkdir -- "$output"
install -m 0644 "$work/assets/$asset" "$work/assets/$asset.sha256" "$output/"
