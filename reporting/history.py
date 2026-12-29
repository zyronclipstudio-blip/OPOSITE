"""
Command history — two views on the same underlying log:

  1. General history: everything run, in order, across all tools.
  2. Per-tool history: just the runs for one specific tool.

This is separate from Guardian's audit log (guardian/guardian.py),
which exists for security/compliance reasons and is append-only and
tamper-evident. History here is the user-facing, friendly view: "what
have I done so far," meant to be browsed and searched, not an audit
trail.
"""

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

from security_redaction import redact_sensitive_text

HISTORY_FILE = Path.home() / ".oposite" / "history.json"

_CREDENTIAL_PAIR_RE = re.compile(
    r"(?i)(?P<scheme>https?://)?(?P<user>[^:/@\s]+):"
    r"(?P<password>[^@/\s]+)@(?P<host>[^/\s?#]+)"
)
_SENSITIVE_VALUE_RE = re.compile(
    r"(?i)(\b(?:password|passwd|token|api[_-]?key|secret|authorization)\b"
    r"\s*[=:]\s*)([^\s,;&]+)"
)


def _redact_sensitive(value: str) -> str:
    """Remove common credentials before persisting user-facing history."""
    return redact_sensitive_text(value)


def _ensure_storage():
    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not HISTORY_FILE.exists():
        HISTORY_FILE.write_text(json.dumps([], indent=2))


def _load() -> list[dict]:
    _ensure_storage()
    try:
        entries = json.loads(HISTORY_FILE.read_text(encoding="utf-8"))
        if not isinstance(entries, list) or any(not isinstance(entry, dict) for entry in entries):
            raise ValueError("history must be a JSON array of objects")
        return entries
    except (OSError, UnicodeError, ValueError) as exc:
        # Preserve damaged history instead of crashing the CLI or silently
        # overwriting the user's only copy on the next record().
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = HISTORY_FILE.with_name(
            f"{HISTORY_FILE.stem}.corrupt-{stamp}{HISTORY_FILE.suffix}"
        )
        try:
            HISTORY_FILE.replace(backup)
            _ensure_storage()
            logging.getLogger(__name__).warning(
                "Invalid command history was preserved as %s; starting a new history.",
                backup.name,
            )
        except OSError:
            logging.getLogger(__name__).exception(
                "Command history was invalid and could not be backed up."
            )
        return []


def _save(entries: list[dict]):
    HISTORY_FILE.write_text(json.dumps(entries, indent=2))


def record(tool: str, target: str, phrase: str, outcome: str, summary: str = ""):
    """
    Log one completed (or blocked/cancelled) command.
    outcome: "completed" | "blocked" | "cancelled" | "error"
    """
    entries = _load()
    entries.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool,
        "target": _redact_sensitive(target),
        "phrase": _redact_sensitive(phrase),
        "outcome": outcome,
        "summary": _redact_sensitive(summary),
    })
    _save(entries)


def general_history(limit: int = 20) -> list[dict]:
    """Most recent commands across every tool, newest first."""
    entries = _load()
    return list(reversed(entries))[:limit]


def tool_history(tool: str, limit: int = 20) -> list[dict]:
    """Most recent commands for ONE specific tool, newest first."""
    entries = [e for e in _load() if e["tool"] == tool]
    return list(reversed(entries))[:limit]


def format_history(entries: list[dict], heading: str) -> str:
    """Render a history list as readable terminal output."""
    if not entries:
        return f"\n{heading}\n(nothing here yet)"

    lines = [f"\n{heading}", "-" * len(heading)]
    for e in entries:
        ts = e["timestamp"].split("T")[0]  # just the date, keep it readable
        status_marker = {
            "completed": "[done]",
            "blocked": "[blocked by Guardian]",
            "cancelled": "[cancelled]",
            "error": "[error]",
        }.get(e["outcome"], e["outcome"])

        lines.append(f"  [{ts}] {e['tool']:<16} {e['target']:<25} {status_marker}")
        if e.get("summary"):
            lines.append(f"           {e['summary']}")

    return "\n".join(lines)
