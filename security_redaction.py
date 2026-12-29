"""Shared redaction for secrets embedded in logs and tool output."""

from __future__ import annotations

import re

_SECRET_KEYS = (
    r"(?:password|passwd|(?:access|refresh|id)?[_-]?token|api[_-]?key|"
    r"secret(?:[_-]?key)?|client[_-]?secret|authorization|set-cookie|"
    r"cookie|private[_-]?key|service[_-]?role[_-]?key)"
)
_SECRET_FIELD_NAME = rf"""\\?["']?\b{_SECRET_KEYS}\b\\?["']?"""

_CREDENTIAL_PAIR_RE = re.compile(
    r"(?i)(?P<scheme>https?://)?(?P<user>[^:/@\s]+):"
    r"(?P<password>[^@/\s]+)@(?P<host>[^/\s?#]+)"
)
_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
_QUOTED_SECRET_FIELD_RE = re.compile(
    rf"""(?i)(?P<prefix>{_SECRET_FIELD_NAME}\s*[=:]\s*)"""
    r"""(?P<quote>\\?["'])(?P<value>(?:\\.|(?!(?P=quote)).)*)(?P=quote)"""
)
_UNQUOTED_SECRET_FIELD_RE = re.compile(
    r"(?i)(" + _SECRET_FIELD_NAME + r"""\s*[=:]\s*)([^\s,;&}"'\\]+)"""
)
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
    r".*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    re.DOTALL,
)


def redact_sensitive_text(value: str) -> str:
    """Redact common credentials, including JSON-style quoted fields."""
    value = str(value)
    value = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED PRIVATE KEY]", value)
    value = _CREDENTIAL_PAIR_RE.sub(
        lambda match: (match.group("scheme") or "")
        + match.group("user")
        + ":[REDACTED]@"
        + match.group("host"),
        value,
    )
    value = _BEARER_TOKEN_RE.sub("Bearer [REDACTED]", value)
    value = _QUOTED_SECRET_FIELD_RE.sub(
        lambda match: match.group("prefix")
        + match.group("quote")
        + "[REDACTED]"
        + match.group("quote"),
        value,
    )
    return _UNQUOTED_SECRET_FIELD_RE.sub(
        lambda match: match.group(1) + "[REDACTED]", value
    )
