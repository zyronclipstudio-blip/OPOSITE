"""Validation helpers for the signed-by-metadata OPOSITE release package."""

import hashlib
import re
import shutil
import zipfile
from pathlib import Path

from engine.installer import _safe_extract_zip


def verify_release_digest(data: bytes, expected_digest: str) -> None:
    """Reject release assets that do not match GitHub's SHA-256 digest."""
    match = re.fullmatch(r"sha256:([0-9a-fA-F]{64})", str(expected_digest or ""))
    if not match:
        raise ValueError("release does not provide a valid SHA-256 digest")
    actual = hashlib.sha256(data).hexdigest()
    if actual.lower() != match.group(1).lower():
        raise ValueError("downloaded update failed SHA-256 verification")


def extract_release_app(archive_path: str, destination: str) -> str:
    """Safely extract a release ZIP and return its validated app directory."""
    root = Path(destination)
    if root.exists():
        if root.is_symlink() or not root.is_dir():
            raise ValueError("update staging path is not a normal directory")
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(archive_path, "r") as archive:
            corrupt_member = archive.testzip()
            if corrupt_member is not None:
                raise ValueError(f"update archive is corrupt: {corrupt_member}")
            _safe_extract_zip(archive, str(root))

        entries = list(root.iterdir())
        app_dir = entries[0] if len(entries) == 1 and entries[0].is_dir() else root
        if not (app_dir / "OPOSITE.exe").is_file():
            raise ValueError("update archive does not contain OPOSITE.exe")
        return str(app_dir)
    except Exception:
        shutil.rmtree(root, ignore_errors=True)
        raise
