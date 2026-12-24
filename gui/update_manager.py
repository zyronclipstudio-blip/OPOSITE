"""Safe extraction helpers for OPOSITE's self-updater."""

import hashlib
import os
import shutil
import stat
import zipfile


def safe_extract_update_zip(
    archive: zipfile.ZipFile,
    destination: str,
    *,
    max_members: int = 50000,
    max_uncompressed_bytes: int = 2_000_000_000,
) -> None:
    """Extract a release archive while rejecting traversal and link entries."""
    root = os.path.realpath(destination)
    os.makedirs(root, exist_ok=True)
    members = archive.infolist()
    if len(members) > max_members:
        raise ValueError("Update archive contains too many entries")

    total_size = 0
    for member in members:
        name = member.filename.replace("\\\\", "/").replace("\\", "/")
        parts = name.split("/")
        if (
            not name or name.startswith("/") or name.startswith("//")
            or (len(name) >= 2 and name[1] == ":")
            or any(part in ("", ".", "..") for part in parts[:-1])
            or ".." in parts
            or stat.S_ISLNK(member.external_attr >> 16)
        ):
            raise ValueError(f"Unsafe update archive member: {member.filename}")
        total_size += member.file_size
        if total_size > max_uncompressed_bytes:
            raise ValueError("Update archive exceeds the extraction size limit")

        target = os.path.realpath(os.path.join(root, *parts))
        if os.path.commonpath((root, target)) != root:
            raise ValueError(f"Update archive member escapes destination: {member.filename}")
        if member.is_dir():
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with archive.open(member) as source, open(target, "wb") as output:
            shutil.copyfileobj(source, output)


def verify_sha256_digest(data: bytes, digest: str) -> None:
    """Reject release payloads without a matching GitHub SHA-256 digest."""
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        raise ValueError("Release does not provide a SHA-256 digest")
    expected = digest.partition(":")[2].lower()
    if len(expected) != 64 or any(char not in "0123456789abcdef" for char in expected):
        raise ValueError("Release SHA-256 digest is malformed")
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Update package failed SHA-256 verification")
