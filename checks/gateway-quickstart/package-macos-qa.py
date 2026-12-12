"""Package the exact application and helper that passed native macOS CI."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from package import MANAGED_ASSEMBLIES, RELEASE_VERSION, ROOT, TARGETS


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def package(architecture, app, native, output):
    target = f"macos-{architecture}"
    with tempfile.TemporaryDirectory(prefix="bp-mac-package-", dir=output.parent) as temp:
        build = Path(temp)
        helpers = build / "quic"
        helpers.mkdir()
        shutil.copytree(app, build / "unix-app")
        helper = helpers / TARGETS[target].helper
        shutil.copy2(native / "BlockPost.Quic", helper)
        ctest = helper.with_suffix(".ctest.xml")
        shutil.copy2(native / "ctest.xml", ctest)
        receipt = {
            "target": target,
            "sourceRevision": subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
            ).strip(),
            "helperSha256": sha256(helper),
            "managedSha256": {name: sha256(app / name) for name in MANAGED_ASSEMBLIES},
            "helperVersion": subprocess.check_output([str(helper), "--version"], text=True),
            "opensslProvenance": json.loads((native / "blockpost-openssl-provenance.json").read_bytes()),
            "ctestSha256": sha256(ctest),
        }
        receipt_path = helper.with_suffix(".verification.json")
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        subprocess.run([
            sys.executable, "-B", str(Path(__file__).with_name("package.py")),
            RELEASE_VERSION, str(build), str(output), "--platform", target,
        ], check=True)
        archive = next(output.glob("*.tar.gz"))
        extracted = build / "packaged-helper"
        with tarfile.open(archive, "r:gz") as release:
            with release.extractfile(f"app/quic/{target}/BlockPost.Quic") as stream:
                extracted.write_bytes(stream.read())
        if sha256(extracted) != receipt["helperSha256"]:
            raise ValueError(f"The packaged helper differs from the native test binary: {target}")
        build_info = subprocess.check_output(["xcrun", "vtool", "-show-build", str(extracted)], text=True)
        if not re.search(r"^\s*minos\s+15\.0(?:\.0)?\s*$", build_info, re.MULTILINE):
            raise ValueError(f"Unexpected deployment target in {archive.name}\n{build_info}")
        shutil.copy2(ctest, output / "ctest.xml")
        shutil.copy2(receipt_path, output / "native-verification.json")
        (output / "packaged-helper-macho.txt").write_text(build_info, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("architecture", choices=("x64", "arm64"))
    parser.add_argument("app", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("output", type=Path)
    package(**vars(parser.parse_args()))
