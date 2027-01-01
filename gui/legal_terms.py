"""Shared authorized-use terms and versioned desktop acceptance evidence."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_APP_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
TERMS_PATH = _APP_ROOT / "site" / "data" / "authorized-use-terms.json"


class TermsError(Exception):
    """Terms content or acceptance evidence is unavailable or invalid."""


def _canonical_hash(terms: dict[str, Any]) -> str:
    payload = json.dumps(
        terms, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def load_terms() -> dict[str, Any]:
    try:
        terms = json.loads(TERMS_PATH.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise TermsError("OPOSITE's authorized-use terms could not be loaded. Startup is blocked.") from exc
    if (
        not isinstance(terms, dict)
        or not isinstance(terms.get("version"), str)
        or not terms["version"].strip()
        or not isinstance(terms.get("title"), str)
        or not isinstance(terms.get("summary"), str)
        or not isinstance(terms.get("sections"), list)
        or not isinstance(terms.get("agreement"), str)
    ):
        raise TermsError("OPOSITE's authorized-use terms have an invalid format. Startup is blocked.")
    for section in terms["sections"]:
        if (
            not isinstance(section, dict)
            or not isinstance(section.get("heading"), str)
            or not isinstance(section.get("paragraphs", []), list)
            or not isinstance(section.get("bullets", []), list)
        ):
            raise TermsError("OPOSITE's authorized-use terms have an invalid section. Startup is blocked.")
    return terms


def format_terms(terms: dict[str, Any]) -> str:
    """Format the same canonical terms used by the website for desktop reading."""
    lines = [
        terms["title"],
        f"Version {terms['version']}",
        "",
        terms["summary"],
        "",
    ]
    for section in terms["sections"]:
        lines.extend((section["heading"], ""))
        lines.extend(section.get("paragraphs", []))
        if section.get("bullets"):
            lines.extend(f"• {item}" for item in section["bullets"])
        lines.append("")
    lines.extend(("Agreement", "", terms["agreement"]))
    return "\n".join(lines)


def acceptance_is_current(path: str | os.PathLike[str], terms: dict[str, Any] | None = None) -> bool:
    """Return true only for a valid, timestamped acceptance of this exact terms version."""
    try:
        current = terms if terms is not None else load_terms()
        record = json.loads(Path(path).read_text(encoding="utf-8"))
        accepted_at = datetime.fromisoformat(record["accepted_at"])
        return (
            isinstance(record, dict)
            and record.get("status") == "accepted"
            and record.get("terms_version") == current["version"]
            and record.get("terms_sha256") == _canonical_hash(current)
            and accepted_at.tzinfo is not None
            and accepted_at.utcoffset() == timedelta(0)
        )
    except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        return False


def write_acceptance_record(
    path: str | os.PathLike[str],
    terms: dict[str, Any] | None = None,
    accepted_at: datetime | None = None,
) -> dict[str, str]:
    """Atomically save the accepted terms version, content hash and UTC timestamp."""
    current = terms if terms is not None else load_terms()
    timestamp = accepted_at or datetime.now(timezone.utc)
    if timestamp.tzinfo is None or timestamp.utcoffset() != timedelta(0):
        raise ValueError("accepted_at must be a timezone-aware UTC datetime")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "status": "accepted",
        "terms_version": current["version"],
        "terms_sha256": _canonical_hash(current),
        "accepted_at": timestamp.astimezone(timezone.utc).isoformat(timespec="seconds"),
    }
    temporary_path = None
    try:
        descriptor, temporary_path = tempfile.mkstemp(
            prefix=".terms-acceptance-", suffix=".tmp", dir=str(target.parent)
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(output.fileno(), 0o600)
                except OSError:
                    pass
            json.dump(record, output, ensure_ascii=False, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_path, target)
        temporary_path = None
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    except OSError as exc:
        raise TermsError("Could not securely save terms acceptance. OPOSITE will not continue.") from exc
    finally:
        if temporary_path:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass
    return record
