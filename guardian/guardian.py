"""OPOSITE confirmation and audit gate.

Active and intrusive operations are previewed and require explicit
operator confirmation. Decisions are recorded in a local audit log.
External targets do not need to be pre-registered. The registry and
remote worker separately protect OPOSITE-owned infrastructure.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

SCOPE_FILE = Path.home() / ".oposite" / "scope.json"
AUDIT_LOG = Path.home() / ".oposite" / "audit.log"


def _ensure_storage():
    SCOPE_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not SCOPE_FILE.exists():
        SCOPE_FILE.write_text(json.dumps({"authorized_targets": []}, indent=2))
    if not AUDIT_LOG.exists():
        AUDIT_LOG.touch()


def load_scope() -> list[str]:
    """Load optional saved targets for dashboard use; this list never gates scans."""
    _ensure_storage()
    data = json.loads(SCOPE_FILE.read_text())
    return data.get("authorized_targets", [])


def add_to_scope(target: str):
    _ensure_storage()
    data = json.loads(SCOPE_FILE.read_text())
    if target not in data["authorized_targets"]:
        data["authorized_targets"].append(target)
        SCOPE_FILE.write_text(json.dumps(data, indent=2))
    _audit("scope_add", target, "target added to authorized scope")


def remove_from_scope(target: str):
    _ensure_storage()
    data = json.loads(SCOPE_FILE.read_text())
    if target in data["authorized_targets"]:
        data["authorized_targets"].remove(target)
        SCOPE_FILE.write_text(json.dumps(data, indent=2))
    _audit("scope_remove", target, "target removed from authorized scope")


def _audit(event: str, target: str, detail: str):
    _ensure_storage()
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "target": target,
        "detail": detail,
    }
    with AUDIT_LOG.open("a") as f:
        f.write(json.dumps(entry) + "\n")


def requires_confirmation(intent) -> bool:
    return intent.risk in ("active", "intrusive")


def preview(intent) -> str:
    """Return the human-readable preview shown before confirmation."""
    lines = [
        "-" * 50,
        "OPERATION PREVIEW",
        "-" * 50,
        f"  Action      : {intent.description}",
        f"  Target      : {intent.target or 'n/a'}",
        f"  Risk level  : {intent.risk.upper()}",
        f"  Tool        : {intent.tool}",
        "-" * 50,
    ]
    return "\n".join(lines)


def confirm_message(intent) -> str:
    """
    The actual question shown in the confirm dialog - wording that
    scales with real risk instead of using the same tone for a
    read-only lookup and a tool that actively sends traffic at the
    target. A low-risk pattern still needs a real answer; an
    intrusive one should feel like it needs one.
    """
    base = intent.description
    if intent.risk == "intrusive":
        return (
            f"{base}\n\n"
            "This is an ACTIVE, intrusive test - it sends real traffic/requests "
            "at the target, not just passive observation.\n\n"
            "Proceed only if you own this target or have explicit permission to test it."
        )
    if intent.risk == "active":
        return (
            f"{base}\n\n"
            "This actively probes the target (not just passive observation).\n\n"
            "Proceed only if you own this target or have explicit permission to test it."
        )
    return f"{base}\n\nProceed with this operation?"


def record_decision(intent, decision: str):
    """decision: 'confirmed' | 'cancelled' | 'blocked'"""
    _audit(decision, intent.target or "n/a", intent.description)


def gate(intent, confirm_callback) -> bool:
    """
    Full Guardian gate for a single intent.
    confirm_callback: a function that takes the preview string and
    returns True/False (how the CLI actually asks the user).
    Returns True if the intent may proceed, False otherwise.
    """
    # Active/intrusive operations need one explicit per-run confirmation.
    # Passive lookups pass through and are recorded without a prompt.
    if requires_confirmation(intent):
        print("\n" + preview(intent))
        proceed = confirm_callback(intent)
        if not proceed:
            record_decision(intent, "cancelled")
            return False
        record_decision(intent, "confirmed")
        return True

    # passive operations still get logged, no confirmation required
    record_decision(intent, "confirmed")
    return True
