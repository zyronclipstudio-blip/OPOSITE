"""Integrity checks for OPOSITE desktop release installers."""
import hashlib


def verify_sha256(data: bytes, expected: str) -> None:
    """Reject missing or mismatched GitHub release asset digests."""
    expected = (expected or "").lower().removeprefix("sha256:")
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError("Release does not provide a valid SHA-256 digest")
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Update installer SHA-256 verification failed")
