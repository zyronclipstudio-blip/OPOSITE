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
import re
from datetime import datetime, timezone
from pathlib import Path

HISTORY_FILE = Path.home() / ".oposite" / "history.json"

LEGACY_HISTORY_FILE = HISTORY_FILE


def configure_storage_dir(directory: str | Path) -> Path:
    """Store command history in the selected workspace, preserving old history."""
    global HISTORY_FILE
    destination = Path(directory).expanduser().resolve() / "Logs" / "history.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    if not destination.exists() and LEGACY_HISTORY_FILE.exists():
        import shutil
        shutil.copy2(LEGACY_HISTORY_FILE, destination)
    HISTORY_FILE = destination
    return HISTORY_FILE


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
    value = _CREDENTIAL_PAIR_RE.sub(
        lambda match: (match.group("scheme") or "") + match.group("user")
        + ":[REDACTED]@" + match.group("host"),
        str(value),
    )
    return _SENSITIVE_VALUE_RE.sub(r"\1[REDACTED]", value)


def _ensure_storage():
    HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not HISTORY_FILE.exists():
        HISTORY_FILE.write_text(json.dumps([], indent=2))


def _load() -> list[dict]:
    _ensure_storage()
    return json.loads(HISTORY_FILE.read_text())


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
