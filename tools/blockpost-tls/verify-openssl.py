#!/usr/bin/env python3
# SPDX-License-Identifier: MIT

"""Verify the pinned OpenSSL source archive offline before using it."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


LOCK_PATH = Path(__file__).with_name("openssl-source.json")
BAD_SIGNATURE_STATES = {
    b"BADARMOR", b"BADSIG", b"ERROR", b"ERRSIG", b"EXPSIG", b"EXPKEYSIG",
    b"FAILURE", b"KEYEXPIRED", b"KEYREVOKED", b"NODATA", b"NO_PUBKEY",
    b"REVKEYSIG", b"SIGEXPIRED",
}


def load_lock():
    lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    if not isinstance(lock, dict):
        raise ValueError("the OpenSSL source lock must be a JSON object")
    fields = {
        "version", "sha256", "signing_fingerprint",
        "source_url", "signature_url", "public_keys_url",
    }
    if set(lock) != fields or not all(isinstance(value, str) for value in lock.values()):
        raise ValueError("invalid OpenSSL source lock")
    if not re.fullmatch(r"[0-9a-f]{64}", lock["sha256"]):
        raise ValueError("invalid archive SHA-256 in the OpenSSL source lock")
    if not re.fullmatch(r"[0-9A-F]{40}", lock["signing_fingerprint"]):
        raise ValueError("invalid OpenPGP fingerprint in the OpenSSL source lock")
    return lock


def sha256(archive):
    digest = hashlib.sha256()
    for chunk in iter(lambda: archive.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def require_pinned_signer(status, fingerprint):
    records = [
        row.split() for row in status.splitlines()
        if row.startswith(b"[GNUPG:] ")
    ]
    good = [row for row in records if row[1:2] == [b"GOODSIG"]]
    valid = [row for row in records if row[1:2] == [b"VALIDSIG"]]
    if len(good) != 1 or len(valid) != 1 or any(
        row[1:2] and row[1] in BAD_SIGNATURE_STATES for row in records
    ):
        raise ValueError("expected one valid and active OpenPGP release signature")

    signature = valid[0]
    # GnuPG reports the signing subkey first and its primary key at the end.
    # The source lock pins the primary certificate, so subkey rotation is safe.
    if len(signature) not in (11, 12):
        raise ValueError("unexpected GnuPG signature status")
    primary = signature[11] if len(signature) == 12 else signature[2]
    if primary.upper() != fingerprint.encode("ascii"):
        raise ValueError("release signature is not from the pinned OpenPGP certificate")


def verify(archive_path, signature_path, public_keys_path, gpg, lock):
    signature = signature_path.resolve(strict=True)
    public_keys = public_keys_path.resolve(strict=True)
    executable = shutil.which(gpg)
    if executable is None:
        raise ValueError("GnuPG executable is unavailable")
    executable = str(Path(executable).resolve())
    with archive_path.open("rb") as archive:
        if sha256(archive) != lock["sha256"]:
            raise ValueError("archive SHA-256 does not match the OpenSSL source lock")
        archive.seek(0)
        with tempfile.TemporaryDirectory(prefix="blockpost-openssl-gpg-") as home:
            # Relative names work with native GnuPG and Git for Windows' MSYS build.
            shutil.copyfile(signature, Path(home) / "release.asc")
            command = [
                executable, "--no-options", "--homedir", ".", "--batch", "--no-tty",
                "--no-auto-key-import", "--no-auto-key-retrieve",
                "--no-auto-key-locate", "--status-fd", "1",
            ]
            with public_keys.open("rb") as key_data:
                imported = subprocess.run(
                    [*command, "--import-options", "import-minimal", "--import"],
                    cwd=home, stdin=key_data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=60, check=False,
                )
            if imported.returncode != 0:
                raise ValueError("could not import the OpenSSL public certificates")
            verified = subprocess.run(
                [*command, "--verify", "--", "release.asc", "-"],
                cwd=home, stdin=archive, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=120, check=False,
            )
            if verified.returncode != 0:
                raise ValueError("OpenSSL detached signature verification failed")
            require_pinned_signer(verified.stdout, lock["signing_fingerprint"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--signature", required=True, type=Path)
    parser.add_argument("--public-keys", required=True, type=Path)
    parser.add_argument("--gpg", default="gpg", help="path to the GnuPG executable")
    args = parser.parse_args()

    try:
        lock = load_lock()
        verify(args.archive, args.signature, args.public_keys, args.gpg, lock)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"OpenSSL source verification failed: {error}\n")
    print(f"Verified OpenSSL {lock['version']} source (SHA-256 and OpenPGP signature).")


if __name__ == "__main__":
    main()
