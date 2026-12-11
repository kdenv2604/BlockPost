"""Package BlockPost Gateway 4.0.0 from a clean checkout and native QA outputs.

Each build/quic/<helper> needs two adjacent files: <helper>.verification.json
and <helper>.ctest.xml. The JSON fields are target, sourceRevision, helperSha256,
managedSha256 (BlockPost.dll and BlockPost.Gateway.dll), helperVersion (full
--version stdout), opensslProvenance (blockpost-openssl-provenance.json contents)
and ctestSha256 (SHA-256 of ctest --output-junit output). Capture these on the
target from the exact clean build and binaries used for the native checks.

The FreeBSD 4.0.0 release add-on uses the already tested application and helper
from 15c6a93a, plus the tested SQLite library from build/sqlite/<target>/.
The deployment files come from a separate clean checkout revision.
"""

import argparse
import gzip
import hashlib
import io
import json
import re
import struct
import subprocess
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import NamedTuple


ROOT = Path(__file__).resolve().parents[2]
RELEASE_VERSION = "4.0.0"
TLS_PROFILE = "blockpost-pq-tls13-v4"
GO_BUILD_INFO = b"\xff Go buildinf:"
MANAGED_ASSEMBLIES = ("BlockPost.dll", "BlockPost.Gateway.dll")
OPENSSL_LOCK = ROOT / "tools/blockpost-tls/openssl-source.json"
REQUIRED_CTEST = {
    "tls_profile_and_loopback", "tls_identity_input", "tls_peer_header", "tls_relay",
    "tls_net_socket", "tls_tcp_commands", "tls_quic_commands", "tls_stdio_bridge",
    "tls_inner_channel", "tls_inner_commands", "tls_wss_http", "tls_wss_commands",
    "tls_source_policy", "tls_static_link", "tls_build_identity",
}


class Target(NamedTuple):
    helper: str
    openssl_target: str
    machine: int
    elf_class: int = 0
    elf_osabi: int = 0


TARGETS = {
    "linux-x64": Target("linux-amd64", "linux-x86_64", 0x3E, 2, 0),
    "linux-arm64": Target("linux-arm64", "linux-aarch64", 0xB7, 2, 0),
    "freebsd-i386": Target("freebsd-386", "BSD-x86-elf", 0x03, 1, 9),
    "freebsd-x64": Target("freebsd-amd64", "BSD-x86_64", 0x3E, 2, 9),
    "freebsd-arm64": Target("freebsd-arm64", "BSD-aarch64", 0xB7, 2, 9),
    "windows-x64": Target("windows-amd64.exe", "VC-WIN64A", 0x8664),
    "windows-arm64": Target("windows-arm64.exe", "VC-WIN64-ARM", 0xAA64),
    "macos-x64": Target("darwin-amd64", "darwin64-x86_64-cc", 0x01000007),
    "macos-arm64": Target("darwin-arm64", "darwin64-arm64-cc", 0x0100000C),
}
DOCS = ("DEPLOY.md", "FREEBSD.md", "LINUX-ARM64.md", "MACOS.md", "WINDOWS.md", "protocol.md", "THIRD-PARTY.md",
        "SSH-CUTOVER.md", "SSH-CUTOVER.ru.md")
FREEBSD_EXECUTABLES = (
    "deploy/freebsd/blockpost_gateway",
    "deploy/freebsd/install-runtime.sh",
    "deploy/freebsd/run-gateway.sh",
)
FREEBSD_DEPLOY_FILES = FREEBSD_EXECUTABLES + (
    "deploy/freebsd/RUNTIME.md",
    "deploy/freebsd/direct.json.example",
    "deploy/freebsd/exchange.json.example",
    "deploy/freebsd/outbound.json.example",
    "deploy/freebsd/trust.json.example",
)
FREEBSD_RELEASE_SOURCE = "15c6a93a99ddf7e35612f86430d744406df0602b"
# Опубликованный потомок 15c6a93a добавляет только открытые ключи проверки выпуска.
FREEBSD_RELEASE_PACKAGING_BASE = "d6d38ed8de83d47ceaad6ef550f936d86082a36f"
FREEBSD_RELEASE_APP_MANIFEST_SHA256 = "0f501e464c23c201fc24b1e8d348f2f7de2e1638eba02be0ae05ca84302c3817"
FREEBSD_RELEASE_HELPER_SHA256 = {
    "freebsd-i386": "158ff930583c6a2f885482e35e759466cdd799c8be9726906f69b37d369e5d92",
    "freebsd-x64": "e5d3e4ea1cb2afd1abdfa88362725ce2d29444bdf03c48113365eee84b896109",
    "freebsd-arm64": "8659007e4fee149febe9399ccd0237cd75edb4e6ab95b1529df7043dc409fbde",
}
FREEBSD_SQLITE_VERSION = "3.55.0"
FREEBSD_SQLITE_PATH = "deploy/freebsd/libsqlite3.so.0"
FREEBSD_SQLITE_NOTICE = "deploy/freebsd/SQLITE.md"
FREEBSD_SQLITE_SHA256 = {
    "freebsd-i386": "00d08faaab214fc78594e0fa0baa36c6b36cea0cff459455580babc0b2e3187c",
    "freebsd-x64": "fdc6037b17265da262ee22d50cc85ea94dceaf6badce9217c8ba6d2d35a6d196",
    "freebsd-arm64": "0695ae72b797c469172db401d1785fe7d8e0890f27c14ce06887e45f4b822b85",
}
FREEBSD_RELEASE_PACKAGING_FILES = frozenset(FREEBSD_DEPLOY_FILES + (
    FREEBSD_SQLITE_NOTICE, "checks/gateway-quickstart/package.py", "docs/FREEBSD.md", "install-freebsd.sh",
))
LEGACY_API = (b"SealRequest", b"ImportRecipientKey", b"VaultExchangeKeyStore", b"ServerExchangeKeyStore",
              b"GatewayIntroductionClient", b"GatewayOutboundHandshake")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pe_machine(data):
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("Invalid PE image")
    pe, = struct.unpack_from("<I", data, 0x3C)
    if pe < 64 or pe + 26 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("Invalid PE image")
    optional_size, flags, magic = struct.unpack_from("<HHH", data, pe + 20)
    if (optional_size < 112 or pe + 24 + optional_size > len(data) or magic != 0x20B
            or not flags & 0x0002 or flags & 0x2000):
        raise ValueError("Expected a PE32+ executable image")
    return struct.unpack_from("<H", data, pe + 4)[0]


def matches_elf(data, architecture, allowed_types):
    minimum = 52 if architecture.elf_class == 1 else 64
    expected = b"\x7fELF" + bytes((architecture.elf_class, 1, 1, architecture.elf_osabi))
    if len(data) < minimum or data[:8] != expected:
        return False
    file_type, machine, version = struct.unpack_from("<HHI", data, 16)
    return file_type in allowed_types and machine == architecture.machine and version == 1


def verify_helper(target, data, revision):
    architecture = TARGETS[target]
    if GO_BUILD_INFO in data or b"github.com/quic-go/quic-go" in data:
        raise ValueError(f"Old Go transport helper: {target}")
    if target.startswith("windows-"):
        matches = pe_machine(data) == architecture.machine
    elif target.startswith("macos-"):
        # Thin, little-endian Mach-O 64, one CPU type and MH_EXECUTE.
        matches = (len(data) >= 32 and data[:4] == b"\xcf\xfa\xed\xfe"
                   and struct.unpack_from("<I4xI", data, 4) == (architecture.machine, 2))
    else:
        matches = matches_elf(data, architecture, (2, 3))
    if not matches:
        raise ValueError(f"Incorrect native executable architecture: {target}")
    if revision.encode("ascii") + b"\0" not in data or TLS_PROFILE.encode("ascii") not in data:
        raise ValueError(f"The native helper does not contain the expected clean revision and TLS profile: {target}")


def verify_freebsd_sqlite(target, data):
    # Проверенный SQLite собран как FreeBSD ET_DYN. Привязка SHA сохраняет версию и флаги родной сборки.
    if target not in FREEBSD_SQLITE_SHA256 or not matches_elf(data, TARGETS[target], (3,)):
        raise ValueError(f"Incorrect SQLite shared library architecture or ABI: {target}")
    checksum = digest(data)
    if checksum != FREEBSD_SQLITE_SHA256[target] or FREEBSD_SQLITE_VERSION.encode("ascii") + b"\0" not in data:
        raise ValueError(f"SQLite does not match the tested {FREEBSD_SQLITE_VERSION} library: {target}")
    return checksum


def git(*args, binary=False):
    output = subprocess.check_output(("git", "--no-optional-locks", *args), cwd=ROOT, text=not binary)
    return output if binary else output.strip()


def clean_source_revision():
    revision = git("rev-parse", "--verify", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or git("status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("Packaging requires a clean checkout")
    return revision


def verify_freebsd_release_packaging(packaging_revision):
    if (packaging_revision == FREEBSD_RELEASE_PACKAGING_BASE
            or git("merge-base", FREEBSD_RELEASE_PACKAGING_BASE,
                   packaging_revision) != FREEBSD_RELEASE_PACKAGING_BASE):
        raise ValueError("The FreeBSD release add-on requires a packaging commit based on the tested source")
    changed = git("diff", "--no-ext-diff", "--no-renames", "--name-only", "-z",
                  FREEBSD_RELEASE_PACKAGING_BASE, packaging_revision, "--").split("\0")
    unexpected = set(filter(None, changed)) - FREEBSD_RELEASE_PACKAGING_FILES
    if unexpected:
        raise ValueError(f"Changes outside the FreeBSD packaging overlay: {', '.join(sorted(unexpected))}")


def verify_ctest(xml, target):
    root = ET.fromstring(xml)
    if root.tag != "testsuite" or any(root.get(field) != "0" for field in ("failures", "disabled", "skipped")):
        raise ValueError(f"CTest did not report a complete successful suite: {target}")
    tests = root.findall("testcase")
    names = {test.get("name") for test in tests}
    if (root.get("tests") != str(len(tests)) or len(names) != len(tests) or not REQUIRED_CTEST <= names
            or any(test.get("status") != "run" or any(test.find(tag) is not None
                   for tag in ("failure", "error", "skipped")) for test in tests)):
        raise ValueError(f"Required native CTest cases are missing or did not pass: {target}")


def verify_receipt(target, report, xml, version, revision, helper_hash, managed_hashes, lock):
    if (not isinstance(report, dict) or report.get("target") != target or report.get("sourceRevision") != revision
            or report.get("helperSha256") != helper_hash or report.get("managedSha256") != managed_hashes
            or report.get("ctestSha256") != digest(xml)):
        raise ValueError(f"The QA receipt does not match the artifacts at the clean source revision: {target}")
    provenance = report.get("opensslProvenance", {})
    if (not isinstance(provenance, dict)
            or any(provenance.get(field) != lock[field] for field in ("version", "sha256", "signing_fingerprint"))
            or provenance.get("configure_target") != TARGETS[target].openssl_target
            or not isinstance(provenance.get("configure_options"), list)
            or any(option not in provenance["configure_options"] for option in ("no-shared", "no-dso"))):
        raise ValueError(f"The QA receipt does not use the pinned static OpenSSL build: {target}")
    helper_version = report.get("helperVersion", "")
    lines = helper_version.splitlines() if isinstance(helper_version, str) else []
    if (len(lines) != 5 or lines[0] != f"BlockPost.Quic {version}" or lines[1] != f"source={revision}"
            or not lines[2].startswith(f"OpenSSL {lock['version']} ") or lines[3] != f"profile={TLS_PROFILE}"
            or not lines[4].startswith("stage=") or len(lines[4]) == len("stage=")):
        raise ValueError(f"The native --version result does not match the QA receipt: {target}")
    verify_ctest(xml, target)


def check_application_files(app, version, windows):
    deps = json.loads(app["app/BlockPost.Gateway.deps.json"])
    for assembly in MANAGED_ASSEMBLIES:
        if any(symbol in app[f"app/{assembly}"] for symbol in LEGACY_API):
            raise ValueError(f"Old protocol symbols in {assembly}")
        if f"{assembly[:-4]}/{version}" not in deps["libraries"]:
            raise ValueError(f"Incorrect package version in {assembly}")
    expected = ".NETCoreApp,Version=v10.0" + (f"/win-{windows.split('-')[-1]}" if windows else "")
    if deps["runtimeTarget"]["name"] != expected:
        raise ValueError(f"Incorrect runtime target: {deps['runtimeTarget']['name']}")
    if windows and pe_machine(app["app/BlockPost.Gateway.exe"]) != TARGETS[windows].machine:
        raise ValueError(f"Incorrect app host architecture: {windows}")


def application_files(directory):
    app = {f"app/{p.relative_to(directory).as_posix()}": p.read_bytes()
           for p in directory.rglob("*") if p.is_file()}
    if any("RuSar.GoTls" in file or "/quic/" in file or Path(file).stem == "BlockPost.Quic" for file in app):
        raise ValueError("Unexpected second transport helper in the Gateway application")
    return app


def application_manifest_sha256(app):
    # Include every staged file so extra or modified runtime assets fail even if the two main DLLs match.
    manifest = {name: digest(body) for name, body in app.items()}
    return digest(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii"))


def common_files(openssl_version):
    files = {path: (ROOT / path).read_bytes() for path in ("README.md", "LICENSE", "SECURITY.md")}
    paths = [ROOT / "docs" / name for name in DOCS]
    paths.extend((ROOT / "docs/readme").glob("README.*.md"))
    paths.extend((ROOT / "licenses").rglob("*"))
    paths.extend((ROOT / "deploy/gateway").rglob("*"))
    for path in paths:
        relative = path.relative_to(ROOT)
        legacy_license = relative.parts[:2] in (("licenses", "Go"), ("licenses", "quic-go"))
        if (path.is_file() and "nginx" not in relative.parts and relative.name != "CIRCL-LICENSE.txt"
                and not legacy_license):
            files[relative.as_posix()] = path.read_bytes()
    if f"licenses/OpenSSL/{openssl_version}/LICENSE.txt" not in files:
        raise ValueError(f"Missing license for OpenSSL {openssl_version}")
    return files


def freebsd_deploy_files(packaging_revision, freebsd_release_addon=False):
    # Archive committed bytes so ignored files and checkout line endings cannot change the deployment.
    names = FREEBSD_DEPLOY_FILES + ("docs/FREEBSD.md",)
    if freebsd_release_addon:
        names += (FREEBSD_SQLITE_NOTICE,)
    tree = git("ls-tree", "-r", "-z", packaging_revision, "--", *names)
    regular_paths = set()
    for entry in filter(None, tree.split("\0")):
        metadata, name = entry.split("\t", 1)
        mode, kind, _ = metadata.split()
        if kind == "blob" and mode in ("100644", "100755"):
            regular_paths.add(name)
    missing = set(names) - regular_paths
    if missing:
        raise ValueError(f"Missing regular FreeBSD deployment files in the packaging revision: {', '.join(sorted(missing))}")
    return {name: git("cat-file", "blob", f"{packaging_revision}:{name}", binary=True) for name in names}


def archive_mode(name):
    executable = name in FREEBSD_EXECUTABLES or name.endswith(("/BlockPost.Quic", "/blockpost-ssh-cutover"))
    return 0o755 if executable else 0o644


def write(path, files):
    if path.suffix == ".zip":
        with zipfile.ZipFile(path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, body in sorted(files.items()):
                archive.writestr(name, body)
        with zipfile.ZipFile(path) as archive:
            actual = {name: archive.read(name) for name in archive.namelist()}
    else:
        with path.open("xb") as target, gzip.GzipFile(filename="", fileobj=target, mode="wb", mtime=0) as compressed:
            with tarfile.open(fileobj=compressed, mode="w") as archive:
                for name, body in sorted(files.items()):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(body)
                    entry.mode = archive_mode(name)
                    archive.addfile(entry, io.BytesIO(body))
        with tarfile.open(path) as archive:
            archive_members = archive.getmembers()
            for entry in archive_members:
                if entry.mode != archive_mode(entry.name):
                    raise ValueError(f"Incorrect mode for {entry.name} in {path.name}")
            actual = {entry.name: archive.extractfile(entry).read() for entry in archive_members}
    if actual != files:
        raise ValueError(f"Archive verification failed: {path.name}")


def prepare_targets(version, build, targets, revision, lock, freebsd_release_addon):
    apps = {}
    prepared = []
    for target in targets:
        windows = target if target.startswith("windows-") else None
        if windows not in apps:
            app_directory = "unix-app" if windows is None else windows.replace("windows-", "win-") + "-app"
            files = application_files(build / app_directory)
            check_application_files(files, version, windows)
            if freebsd_release_addon and application_manifest_sha256(files) != FREEBSD_RELEASE_APP_MANIFEST_SHA256:
                raise ValueError("The FreeBSD release add-on requires the exact tested portable application")
            apps[windows] = files
        app = apps[windows]
        managed_hashes = {assembly: digest(app[f"app/{assembly}"]) for assembly in MANAGED_ASSEMBLIES}
        helper = build / "quic" / TARGETS[target].helper
        data = helper.read_bytes()
        helper_hash = digest(data)
        if freebsd_release_addon and helper_hash != FREEBSD_RELEASE_HELPER_SHA256[target]:
            raise ValueError(f"The FreeBSD release add-on requires the exact tested native helper: {target}")
        verify_helper(target, data, revision)
        report = json.loads(helper.with_name(helper.name + ".verification.json").read_bytes())
        xml = helper.with_name(helper.name + ".ctest.xml").read_bytes()
        verify_receipt(target, report, xml, version, revision, helper_hash, managed_hashes, lock)
        prepared.append((target, windows, app, data, helper_hash, managed_hashes, report["ctestSha256"]))
    return prepared


def package(version, build, output, platform=None, freebsd_release_addon=False):
    if version != RELEASE_VERSION:
        raise ValueError(f"Expected BlockPost {RELEASE_VERSION}")
    if freebsd_release_addon and platform not in FREEBSD_RELEASE_HELPER_SHA256:
        raise ValueError("The FreeBSD release add-on requires an explicit FreeBSD platform")
    packaging_revision = clean_source_revision()
    revision = packaging_revision
    if freebsd_release_addon:
        verify_freebsd_release_packaging(packaging_revision)
        revision = FREEBSD_RELEASE_SOURCE
        sqlite = (build / "sqlite" / platform / Path(FREEBSD_SQLITE_PATH).name).read_bytes()
        sqlite_hash = verify_freebsd_sqlite(platform, sqlite)
    lock = json.loads(OPENSSL_LOCK.read_bytes())
    targets = (platform,) if platform is not None else tuple(TARGETS)
    prepared = prepare_targets(version, build, targets, revision, lock, freebsd_release_addon)

    receipt = []
    static = common_files(lock["version"])
    freebsd_files = (freebsd_deploy_files(packaging_revision, freebsd_release_addon)
                     if any(target.startswith("freebsd-") for target in targets) else {})
    if clean_source_revision() != packaging_revision:
        raise ValueError("The packaging revision changed while preparing the package")
    output.mkdir()
    for target, windows, app, data, helper_hash, managed_hashes, ctest_hash in prepared:
        files = static | app
        if target.startswith("freebsd-"):
            files.update(freebsd_files)
        if freebsd_release_addon:
            files[FREEBSD_SQLITE_PATH] = sqlite
        name = "app/quic/BlockPost.Quic.exe" if windows else f"app/quic/{target}/BlockPost.Quic"
        files[name] = data
        prefix = "deploy/gateway/"
        if not windows:
            settings = json.loads(files[prefix + "direct.json.example"])
            settings["quicHelper"] = f"/opt/blockpost-gateway/quic/{target}/BlockPost.Quic"
            files[prefix + "direct.json.example"] = (json.dumps(settings, indent=2) + "\n").encode()
        if target == "linux-arm64":
            settings = json.loads(files[prefix + "exchange.json.example"])
            settings["sqliteLibrary"] = "/usr/lib/aarch64-linux-gnu/libsqlite3.so.0.8.6"
            files[prefix + "exchange.json.example"] = (json.dumps(settings, indent=2) + "\n").encode()
        suffix = ".zip" if windows else ".tar.gz"
        archive = output / f"BlockPost-Quantum-Safe-Gateway-{version}-{target}{suffix}"
        write(archive, files)
        archive_bytes = archive.read_bytes()
        checksum = digest(archive_bytes)
        (output / (archive.name + ".sha256")).write_text(f"{checksum}  {archive.name}\n", encoding="ascii", newline="\n")
        entry = {"archive": archive.name, "target": target, "sourceRevision": revision, "sha256": checksum,
                 "sha384": hashlib.sha384(archive_bytes).hexdigest(), "helperSha256": {target: helper_hash},
                 "managedSha256": managed_hashes, "gatewaySha256": managed_hashes["BlockPost.Gateway.dll"],
                 "ctestSha256": ctest_hash}
        if freebsd_release_addon:
            entry["packagingRevision"] = packaging_revision
            entry["applicationManifestSha256"] = FREEBSD_RELEASE_APP_MANIFEST_SHA256
            entry["sqliteSha256"] = sqlite_hash
            entry["sqliteVersion"] = FREEBSD_SQLITE_VERSION
        receipt.append(entry)
        print(f"PASS {archive.name} {checksum}", flush=True)
    (output / "verification.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("build", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--platform", choices=sorted(TARGETS))
    parser.add_argument("--freebsd-release-addon", action="store_true",
                        help="use the already tested 4.0.0 binaries with the FreeBSD deployment overlay")
    args = parser.parse_args()
    if args.version != RELEASE_VERSION:
        parser.error(f"Expected BlockPost {RELEASE_VERSION}")
    if args.freebsd_release_addon and args.platform not in FREEBSD_RELEASE_HELPER_SHA256:
        parser.error("--freebsd-release-addon requires --platform with a FreeBSD target")
    package(args.version, args.build.resolve(strict=True), args.output, args.platform, args.freebsd_release_addon)
