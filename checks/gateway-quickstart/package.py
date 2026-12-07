"""Package and verify BlockPost Gateway Post-Quantum from already built applications."""

import argparse
import gzip
import hashlib
import io
import json
import re
import struct
import tarfile
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
GO_VERSION = b"go1.27.4"
GO_BUILD_INFO = b"\xff Go buildinf:"
TARGETS = {
    "linux-x64": ("linux-amd64", 0x3E, 2, 0),
    "linux-arm64": ("linux-arm64", 0xB7, 2, 0),
    "freebsd-i386": ("freebsd-386", 0x03, 1, 9),
    "freebsd-x64": ("freebsd-amd64", 0x3E, 2, 9),
    "freebsd-arm64": ("freebsd-arm64", 0xB7, 2, 9),
    "windows-x64": ("windows-amd64.exe", 0x8664, None, None),
    "windows-arm64": ("windows-arm64.exe", 0xAA64, None, None),
}
ARCHIVES = {
    ".tar.gz": ("linux-x64", "freebsd-i386"),
    "-linux-x64.tar.gz": ("linux-x64",),
    "-linux-arm64.tar.gz": ("linux-arm64",),
    "-freebsd-x64.tar.gz": ("freebsd-x64",),
    "-freebsd-arm64.tar.gz": ("freebsd-arm64",),
    "-windows-x64.zip": ("windows-x64",),
    "-windows-arm64.zip": ("windows-arm64",),
}
DOCS = ("DEPLOY.md", "FREEBSD.md", "LINUX-ARM64.md", "WINDOWS.md", "protocol.md", "THIRD-PARTY.md",
        "SSH-CUTOVER.md", "SSH-CUTOVER.ru.md")
LEGACY_API = (b"SealRequest", b"ImportRecipientKey", b"VaultExchangeKeyStore", b"ServerExchangeKeyStore",
              b"GatewayIntroductionClient", b"GatewayOutboundHandshake")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pe_machine(data):
    pe, = struct.unpack_from("<I", data, 0x3C)
    if data[:2] != b"MZ" or data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("Invalid PE image")
    return struct.unpack_from("<H", data, pe + 4)[0]


def verify_helper(target, data):
    position = data.find(GO_BUILD_INFO)
    if position < 0 or data[position + 32:position + 33 + len(GO_VERSION)] != bytes((len(GO_VERSION),)) + GO_VERSION:
        raise ValueError(f"Transport helper must be built with {GO_VERSION.decode()}: {target}")
    if b"github.com/cloudflare/circl" in data:
        raise ValueError(f"Unexpected legacy cryptography dependency in transport helper: {target}")
    _, machine, bits, osabi = TARGETS[target]
    if bits is None:
        if pe_machine(data) != machine:
            raise ValueError(f"Incorrect Windows helper architecture: {target}")
        return
    expected = b"\x7fELF" + bytes((bits, 1, 1, osabi))
    if data[:8] != expected or struct.unpack_from("<H", data, 18)[0] != machine:
        raise ValueError(f"Incorrect ELF helper architecture: {target}")


def check_application_files(app, version, windows):
    deps = json.loads(app["app/BlockPost.Gateway.deps.json"])
    for assembly in ("BlockPost.dll", "BlockPost.Gateway.dll"):
        if any(symbol in app[f"app/{assembly}"] for symbol in LEGACY_API):
            raise ValueError(f"Old protocol symbols in {assembly}")
        if f"{assembly[:-4]}/{version}" not in deps["libraries"]:
            raise ValueError(f"Incorrect package version in {assembly}")
    expected = ".NETCoreApp,Version=v10.0" + (f"/win-{windows.split('-')[-1]}" if windows else "")
    if deps["runtimeTarget"]["name"] != expected:
        raise ValueError(f"Incorrect runtime target: {deps['runtimeTarget']['name']}")
    if windows and pe_machine(app["app/BlockPost.Gateway.exe"]) != TARGETS[windows][1]:
        raise ValueError(f"Incorrect app host architecture: {windows}")


def application_files(directory):
    app = {f"app/{p.relative_to(directory).as_posix()}": p.read_bytes()
           for p in directory.rglob("*") if p.is_file()}
    if any("RuSar.GoTls" in file or "/quic/" in file for file in app):
        raise ValueError("Unexpected second transport helper in the Gateway application")
    return app


def common_files():
    files = {path: (ROOT / path).read_bytes() for path in ("README.md", "LICENSE", "SECURITY.md")}
    paths = [ROOT / "docs" / name for name in DOCS]
    paths.extend((ROOT / "docs/readme").glob("README.*.md"))
    paths.extend((ROOT / "licenses").rglob("*"))
    paths.extend((ROOT / "deploy/gateway").rglob("*"))
    for path in paths:
        relative = path.relative_to(ROOT)
        if (path.is_file() and "nginx" not in relative.parts and relative.name != "CIRCL-LICENSE.txt"
                and relative.parts[:3] != ("licenses", "Go", "1.26.4")):
            files[relative.as_posix()] = path.read_bytes()
    if "licenses/Go/1.27.4/stdlib/LICENSE" not in files:
        raise ValueError("Missing license for the Go 1.27.4 standard library")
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
    archives = {suffix: targets for suffix, targets in ARCHIVES.items() if platform is None or targets == (platform,)}
    apps = {}
    helpers = {}
    for suffix, targets in archives.items():
        windows = targets[0] if suffix.endswith(".zip") else None
        if windows not in apps:
            app_directory = "unix-app" if windows is None else windows.replace("windows-", "win-") + "-app"
            files = application_files(build / app_directory)
            check_application_files(files, version, windows)
            apps[windows] = files
    for target in sorted({target for targets in archives.values() for target in targets}):
        filename = TARGETS[target][0]
        data = (build / "quic" / filename).read_bytes()
        verify_helper(target, data)
        helpers[target] = data

    receipt = []
    static = common_files()
    output.mkdir()
    for suffix, targets in archives.items():
        windows = targets[0] if suffix.endswith(".zip") else None
        files = static | apps[windows]
        for target in targets:
            name = "app/quic/BlockPost.Quic.exe" if windows else f"app/quic/{target}/BlockPost.Quic"
            files[name] = helpers[target]
        if targets == ("linux-arm64",):
            prefix = "deploy/gateway/"
            settings = json.loads(files[prefix + "direct.json.example"])
            settings["quicHelper"] = "/opt/blockpost-gateway/quic/linux-arm64/BlockPost.Quic"
            files[prefix + "direct.json.example"] = (json.dumps(settings, indent=2) + "\n").encode()
            settings = json.loads(files[prefix + "exchange.json.example"])
            settings["sqliteLibrary"] = "/usr/lib/aarch64-linux-gnu/libsqlite3.so.0.8.6"
            files[prefix + "exchange.json.example"] = (json.dumps(settings, indent=2) + "\n").encode()
        archive = output / f"BlockPost-Gateway-Post-Quantum-{version}{suffix}"
        write(archive, files)
        checksum = digest(archive.read_bytes())
        (output / (archive.name + ".sha256")).write_text(f"{checksum}  {archive.name}\n", encoding="ascii", newline="\n")
        receipt.append({"archive": archive.name, "sha256": checksum, "helperSha256": {
            target: digest(helpers[target]) for target in targets},
            "gatewaySha256": digest(files["app/BlockPost.Gateway.dll"])})
        print(f"PASS {archive.name} {checksum}", flush=True)
    (output / "verification.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("build", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--platform", choices=sorted(targets[0] for targets in ARCHIVES.values() if len(targets) == 1))
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.version):
        parser.error("Expected a numeric release version")
    package(args.version, args.build.resolve(strict=True), args.output, args.platform)
