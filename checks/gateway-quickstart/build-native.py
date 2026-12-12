"""Build the pinned native dependencies used by the Gateway acceptance checks."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlsplit


TLS_SOURCE = Path(__file__).resolve().parents[2] / "tools/blockpost-tls"
SQLITE_VERSION = "3550000"
SQLITE_AMALGAMATION = "d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214"
SQLITE_WINDOWS = {
    "x64": "5f7a30b2c16df8173222e9f2d32713ee894c0b8bc71e378d5880043ed3820a14",
    "arm64": "510a8a4756e5978b0b62d45f82518fc2d7400ad360f9c0ccadc4a9fb7029c68f",
}
TARGETS = {
    ("Linux", "x64"): "linux-x86_64",
    ("Linux", "arm64"): "linux-aarch64",
    ("Darwin", "x64"): "darwin64-x86_64-cc",
    ("Darwin", "arm64"): "darwin64-arm64-cc",
    ("Windows", "x64"): "VC-WIN64A",
    ("Windows", "arm64"): "VC-WIN64-ARM",
}
MACOS_MINIMUM = "15.0"


def download(url, destination):
    with urllib.request.urlopen(url, timeout=60) as response:
        if urlsplit(response.geturl()).scheme != "https":
            raise RuntimeError(f"Expected an HTTPS download for {url}.")
        with destination.open("xb") as output:
            shutil.copyfileobj(response, output)


def prepare_sqlite(work, output, system, architecture, env):
    if system == "Windows":
        stem = f"sqlite-dll-win-{architecture}-{SQLITE_VERSION}"
        checksum = SQLITE_WINDOWS[architecture]
    else:
        stem = f"sqlite-amalgamation-{SQLITE_VERSION}"
        checksum = SQLITE_AMALGAMATION
    archive_path = work / f"{stem}.zip"
    download(f"https://www.sqlite.org/2026/{archive_path.name}", archive_path)
    if hashlib.sha3_256(archive_path.read_bytes()).hexdigest() != checksum:
        raise RuntimeError(f"Unexpected SQLite SHA3-256 for {archive_path.name}.")

    with zipfile.ZipFile(archive_path) as archive:
        if system == "Windows":
            (output / "sqlite3.dll").write_bytes(archive.read("sqlite3.dll"))
            return
        for name in ("sqlite3.c", "sqlite3.h"):
            (work / name).write_bytes(archive.read(f"{stem}/{name}"))

    compiler = ["cc", "-O2", "-DSQLITE_THREADSAFE=1", "-fPIC"]
    if system == "Darwin":
        compiler.extend(["-dynamiclib", "-Wl,-install_name,@rpath/libsqlite3.dylib"])
        library = output / "libsqlite3.dylib"
    else:
        compiler.extend(["-shared", "-Wl,-soname,libsqlite3.so.0"])
        library = output / "libsqlite3.so.0"
    subprocess.run([*compiler, str(work / "sqlite3.c"), "-o", str(library), "-pthread", "-lm"],
                   env=env, check=True)


def prepare_tls(work, output, system, architecture, env):
    lock = json.loads((TLS_SOURCE / "openssl-source.json").read_text(encoding="utf-8"))
    archive, signature, public_keys = (work / name for name in ("openssl.tar.gz", "openssl.asc", "pubkeys.asc"))
    for key, path in zip(("source_url", "signature_url", "public_keys_url"), (archive, signature, public_keys), strict=True):
        download(lock[key], path)
    openssl_work = work / "openssl"
    install = openssl_work / "install"
    subprocess.run([
        sys.executable, str(TLS_SOURCE / "build-openssl.py"),
        "--archive", str(archive), "--signature", str(signature), "--public-keys", str(public_keys),
        "--target", TARGETS[system, architecture], "--work-dir", str(openssl_work),
    ], check=True, env=env)

    build = work / "native"
    configure = ["cmake", "-S", str(TLS_SOURCE), "-B", str(build), "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                 f"-DBLOCKPOST_OPENSSL_PREFIX={install}"]
    if system == "Darwin":
        cmake_arch = "x86_64" if architecture == "x64" else "arm64"
        configure.extend([f"-DCMAKE_OSX_ARCHITECTURES={cmake_arch}",
                          f"-DCMAKE_OSX_DEPLOYMENT_TARGET={MACOS_MINIMUM}"])
    subprocess.run(configure, env=env, check=True)
    subprocess.run(["cmake", "--build", str(build)], env=env, check=True)
    subprocess.run(["ctest", "--test-dir", str(build), "--output-on-failure",
                    "--output-junit", str(output / "ctest.xml")], env=env, check=True)
    shutil.copy2(install / "blockpost-openssl-provenance.json", output)

    suffix = ".exe" if system == "Windows" else ""
    shutil.copy2(install / "bin" / f"openssl{suffix}", output)
    shutil.copy2(openssl_work / f"openssl-{lock['version']}" / "apps/openssl.cnf", output)
    shutil.copy2(build / f"BlockPost.Quic{suffix}", output)
    subprocess.run([str(output / f"BlockPost.Quic{suffix}"), "--version"], env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--sqlite-only", action="store_true", help="Prepare SQLite without compiling the native helper.")
    args = parser.parse_args()
    system = platform.system()
    architecture = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    if (system, architecture) not in TARGETS:
        parser.error("a supported native Linux, Windows or macOS runner is required")
    env = os.environ.copy()
    if system == "Darwin":
        env["MACOSX_DEPLOYMENT_TARGET"] = MACOS_MINIMUM
        # GnuPG's private agent socket has a short Unix-domain path limit.
        env["TMPDIR"] = "/tmp"
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="blockpost-native-", dir=output.parent) as temp:
        work = Path(temp)
        prepare_sqlite(work, output, system, architecture, env)
        if not args.sqlite_only:
            prepare_tls(work, output, system, architecture, env)


if __name__ == "__main__":
    main()
