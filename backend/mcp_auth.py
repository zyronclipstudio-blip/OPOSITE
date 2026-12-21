"""Security primitives for OPOSITE-owned accounts and MCP OAuth."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets


_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SALT_BYTES = 16
_KEY_BYTES = 32


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def hash_password(password: str) -> str:
    """Hash a password with scrypt and a fresh random salt."""
    if not isinstance(password, str) or len(password) < 12 or len(password) > 1024:
        raise ValueError("Password must be between 12 and 1024 characters.")
    salt = secrets.token_bytes(_SALT_BYTES)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_SCRYPT_N,
                             r=_SCRYPT_R, p=_SCRYPT_P, dklen=_KEY_BYTES)
    return "scrypt$" + str(_SCRYPT_N) + "$" + str(_SCRYPT_R) + "$" + str(_SCRYPT_P) + "$" + _b64url(salt) + "$" + _b64url(derived)


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time verification; malformed or unsupported hashes fail closed."""
    try:
        algorithm, n, r, p, salt_text, key_text = encoded.split("$")
        if algorithm != "scrypt":
            return False
        n_value, r_value, p_value = int(n), int(r), int(p)
        if (n_value, r_value, p_value) != (_SCRYPT_N, _SCRYPT_R, _SCRYPT_P):
            return False
        salt = base64.urlsafe_b64decode(salt_text + "=" * (-len(salt_text) % 4))
        expected = base64.urlsafe_b64decode(key_text + "=" * (-len(key_text) % 4))
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n_value,
                                r=r_value, p=p_value, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except (AttributeError, TypeError, ValueError, UnicodeError):
        return False


def new_opaque_token() -> tuple[str, str]:
    """Return one-time plaintext plus SHA-256 hex digest for persistence."""
    token = secrets.token_urlsafe(32)
    return token, hashlib.sha256(token.encode("ascii")).hexdigest()


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_pkce_s256(verifier: str, challenge: str) -> bool:
    """Validate RFC 7636 S256 PKCE verifier/challenge values."""
    if not isinstance(verifier, str) or not isinstance(challenge, str):
        return False
    if not (43 <= len(verifier) <= 128):
        return False
    try:
        if any(not (c.isalnum() or c in "-._~") for c in verifier):
            return False
        expected = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
        return hmac.compare_digest(expected, challenge)
    except (UnicodeError, ValueError):
        return False


def normalize_email(email: str) -> str:
    """Normalize account email without provider-specific rewrites."""
    if not isinstance(email, str):
        raise ValueError("A valid email address is required.")
    normalized = email.strip().lower()
    if len(normalized) > 320 or normalized.count("@") != 1 or any(c.isspace() for c in normalized):
        raise ValueError("A valid email address is required.")
    local, domain = normalized.split("@", 1)
    if not local or not domain or "." not in domain:
        raise ValueError("A valid email address is required.")
    return normalized
