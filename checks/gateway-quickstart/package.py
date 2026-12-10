"""Package BlockPost Gateway 4.0.0 from a clean checkout and native QA outputs.

Each build/quic/<helper> needs two adjacent files: <helper>.verification.json
and <helper>.ctest.xml. The JSON fields are target, sourceRevision, helperSha256,
managedSha256 (BlockPost.dll and BlockPost.Gateway.dll), helperVersion (full
--version stdout), opensslProvenance (blockpost-openssl-provenance.json contents)
and ctestSha256 (SHA-256 of ctest --output-junit output). Capture these on the
target from the exact clean build and binaries used for the native checks.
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
        minimum = 52 if architecture.elf_class == 1 else 64
        expected = b"\x7fELF" + bytes((architecture.elf_class, 1, 1, architecture.elf_osabi))
        matches = (len(data) >= minimum and data[:8] == expected
                   and struct.unpack_from("<HHI", data, 16) in (
                       (2, architecture.machine, 1), (3, architecture.machine, 1)))
    if not matches:
        raise ValueError(f"Incorrect native executable architecture: {target}")
    if revision.encode("ascii") + b"\0" not in data or TLS_PROFILE.encode("ascii") not in data:
        raise ValueError(f"The native helper does not contain the expected clean revision and TLS profile: {target}")


def clean_source_revision():
    def git(*args):
        return subprocess.check_output(("git", "--no-optional-locks", *args), cwd=ROOT, text=True).strip()

    revision = git("rev-parse", "--verify", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}", revision) or git("status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("Packaging requires a clean checkout at the tested source revision")
    return revision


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
                    entry.mode = 0o755 if name.endswith(("/BlockPost.Quic", "/blockpost-ssh-cutover")) else 0o644
                    archive.addfile(entry, io.BytesIO(body))
        with tarfile.open(path) as archive:
            archive_members = archive.getmembers()
            for entry in archive_members:
                if entry.name.endswith("/BlockPost.Quic") and entry.mode != 0o755:
                    raise ValueError(f"Non-executable helper in {path.name}")
            actual = {entry.name: archive.extractfile(entry).read() for entry in archive_members}
    if actual != files:
        raise ValueError(f"Archive verification failed: {path.name}")


def package(version, build, output, platform=None):
    if version != RELEASE_VERSION:
        raise ValueError(f"Expected BlockPost {RELEASE_VERSION}")
    revision = clean_source_revision()
    lock = json.loads(OPENSSL_LOCK.read_bytes())
    targets = (platform,) if platform is not None else tuple(TARGETS)
    apps = {}
    prepared = []
    for target in targets:
        windows = target if target.startswith("windows-") else None
        if windows not in apps:
            app_directory = "unix-app" if windows is None else windows.replace("windows-", "win-") + "-app"
            files = application_files(build / app_directory)
            check_application_files(files, version, windows)
            apps[windows] = files
        app = apps[windows]
        managed_hashes = {assembly: digest(app[f"app/{assembly}"]) for assembly in MANAGED_ASSEMBLIES}
        helper = build / "quic" / TARGETS[target].helper
        data = helper.read_bytes()
        helper_hash = digest(data)
        verify_helper(target, data, revision)
        report = json.loads(helper.with_name(helper.name + ".verification.json").read_bytes())
        xml = helper.with_name(helper.name + ".ctest.xml").read_bytes()
        verify_receipt(target, report, xml, version, revision, helper_hash, managed_hashes, lock)
        prepared.append((target, windows, app, data, helper_hash, managed_hashes, report["ctestSha256"]))

    receipt = []
    static = common_files(lock["version"])
    if clean_source_revision() != revision:
        raise ValueError("The source revision changed while preparing the package")
    output.mkdir()
    for target, windows, app, data, helper_hash, managed_hashes, ctest_hash in prepared:
        files = static | app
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
        receipt.append({"archive": archive.name, "target": target, "sourceRevision": revision, "sha256": checksum,
                        "sha384": hashlib.sha384(archive_bytes).hexdigest(), "helperSha256": {target: helper_hash},
                        "managedSha256": managed_hashes, "gatewaySha256": managed_hashes["BlockPost.Gateway.dll"],
                        "ctestSha256": ctest_hash})
        print(f"PASS {archive.name} {checksum}", flush=True)
    (output / "verification.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("build", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--platform", choices=sorted(TARGETS))
    args = parser.parse_args()
    if args.version != RELEASE_VERSION:
        parser.error(f"Expected BlockPost {RELEASE_VERSION}")
    package(args.version, args.build.resolve(strict=True), args.output, args.platform)
