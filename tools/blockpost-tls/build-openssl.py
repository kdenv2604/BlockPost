#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile


TARGETS = (
    "linux-x86_64", "linux-aarch64", "BSD-x86_64", "BSD-aarch64",
    "BSD-x86-elf", "darwin64-x86_64-cc", "darwin64-arm64-cc",
    "VC-WIN64A", "VC-WIN64-ARM",
)
CONFIGURE_OPTIONS = (
    "no-shared", "no-dso", "no-legacy", "no-dtls", "no-comp",
    "no-tls1", "no-tls1_1", "no-tls1_2",
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build BlockPost's verified private OpenSSL.")
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--signature", required=True, type=Path)
    parser.add_argument("--public-keys", required=True, type=Path)
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--work-dir", required=True, type=Path)
    parser.add_argument("--gpg", default="gpg")
    parser.add_argument("--perl", default="perl")
    parser.add_argument("--make")
    parser.add_argument("--jobs", type=int, default=min(os.cpu_count() or 1, 8))
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if args.target.startswith("VC-") != (os.name == "nt"):
        parser.error("Use a native Windows compiler environment for VC targets.")

    scripts = Path(__file__).resolve().parent
    lock = json.loads((scripts / "openssl-source.json").read_text(encoding="utf-8"))
    name = "openssl-" + lock["version"]
    work = args.work_dir.resolve()
    work.mkdir(parents=True, mode=0o700, exist_ok=False)
    private_archive = work / (name + ".tar.gz")
    shutil.copyfile(args.archive, private_archive)
    subprocess.run([
        sys.executable, str(scripts / "verify-openssl.py"),
        "--archive", str(private_archive), "--signature", str(args.signature.resolve()),
        "--public-keys", str(args.public_keys.resolve()), "--gpg", args.gpg,
    ], check=True)

    # Распаковываем только проверенную копию в новый каталог сборки.
    with tarfile.open(private_archive, "r:gz") as archive:
        archive.extractall(work, filter="data")
    source = work / name
    prefix = work / "install"
    if os.name == "nt":
        make = [args.make or "nmake"]
    else:
        make = [args.make or "make", "-j", str(args.jobs)]

    subprocess.run([
        args.perl, "Configure", args.target, "--prefix=" + str(prefix),
        "--openssldir=" + str(prefix / "ssl"), "--libdir=lib", *CONFIGURE_OPTIONS,
    ], cwd=source, check=True)
    subprocess.run([*make, "build_sw"], cwd=source, check=True)
    subprocess.run([make[0], "install_sw"], cwd=source, check=True)

    extension = ".lib" if os.name == "nt" else ".a"
    for lib in ("libssl", "libcrypto"):
        if not (prefix / "lib" / (lib + extension)).is_file():
            raise RuntimeError(f"Expected a private static archive for {lib}.")
    provenance = {
        key: lock[key] for key in ("version", "sha256", "signing_fingerprint")
    }
    provenance["configure_target"] = args.target
    provenance["configure_options"] = list(CONFIGURE_OPTIONS)
    (prefix / "blockpost-openssl-provenance.json").write_text(
        json.dumps(provenance, indent=2) + "\n", encoding="utf-8"
    )
    print(f"BLOCKPOST_OPENSSL_PREFIX={prefix}")


if __name__ == "__main__":
    main()
