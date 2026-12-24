"""Verified, rollback-safe updater helpers for OPOSITE desktop releases."""
import hashlib
import os
import shutil
import stat
import zipfile


def verify_sha256(data: bytes, expected: str) -> None:
    """Reject missing or mismatched GitHub release asset digests."""
    expected = (expected or "").lower().removeprefix("sha256:")
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError("Release does not provide a valid SHA-256 digest")
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise ValueError("Update package SHA-256 verification failed")


def safe_extract_update(archive: zipfile.ZipFile, destination: str) -> str:
    """Extract only regular files/directories and return the app folder."""
    root = os.path.realpath(destination)
    os.makedirs(root, exist_ok=True)
    for member in archive.infolist():
        name = member.filename.replace("\\", "/")
        parts = name.split("/")
        mode = member.external_attr >> 16
        file_type = stat.S_IFMT(mode)
        if (
            not name or name.startswith("/") or (len(name) > 1 and name[1] == ":")
            or any(part in (".", "..") for part in parts)
            or stat.S_ISLNK(mode)
            or file_type not in (0, stat.S_IFREG, stat.S_IFDIR)
        ):
            raise ValueError(f"Unsafe update archive member: {member.filename}")
        target = os.path.realpath(os.path.join(root, *[p for p in parts if p]))
        if os.path.commonpath((root, target)) != root:
            raise ValueError(f"Update archive member escapes destination: {member.filename}")
        if member.is_dir():
            os.makedirs(target, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with archive.open(member) as source, open(target, "wb") as output:
                shutil.copyfileobj(source, output)

    entries = os.listdir(root)
    app_dir = os.path.join(root, entries[0]) if len(entries) == 1 and os.path.isdir(os.path.join(root, entries[0])) else root
    if not os.path.isfile(os.path.join(app_dir, "OPOSITE.exe")):
        raise ValueError("Update archive does not contain OPOSITE.exe at its expected root")
    return app_dir
