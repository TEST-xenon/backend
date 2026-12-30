"""A throwaway signing key for a dry run. It is made fresh for every run, kept in a private folder, deleted after.
It exists only so the scanner's release tool can run to the end; whatever it signs is never published."""

from __future__ import annotations

import subprocess
from pathlib import Path

ED25519_PUBLIC_BYTES = 32


def make_throwaway_key(folder: Path) -> tuple[Path, str]:
    """Returns (private key file, public key as hexadecimal). Needs the `openssl` program."""
    key = folder / "dryrun.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(key)], check=True, capture_output=True)
    key.chmod(0o600)
    der = subprocess.run(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
                         check=True, capture_output=True).stdout
    return key, der[-ED25519_PUBLIC_BYTES:].hex()
