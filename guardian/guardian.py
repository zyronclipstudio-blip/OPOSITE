"""
Guardian — OPOSITE's independent safety/control subsystem.

Responsibilities implemented here (v1 scope):
  - Scope enforcement: an intent's target MUST be in the authorized
    scope file, or execution is refused outright.
  - Confirmation gate: any "active" or "intrusive" intent must be
    explicitly previewed and confirmed by the operator before it runs.
  - Audit logging: every decision (allowed, blocked, confirmed,
    cancelled) is appended to an audit log, independent of the tool
    modules themselves.

Guardian does not know how to run any tool. It only decides whether
a given Intent is allowed to proceed, and records that it did.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

SCOPE_FILE = Path.home() / ".oposite" / "scope.json"
AUDIT_LOG = Path.home() / ".oposite" / "audit.log"


class ScopeError(Exception):
    pass


def _ensure_storage():
    SCOPE_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not SCOPE_FILE.exists():
        SCOPE_FILE.write_text(json.dumps({"authorized_targets": []}, indent=2))
    if not AUDIT_LOG.exists():
        AUDIT_LOG.touch()


def load_scope() -> list[str]:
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


def check_scope(target: str) -> bool:
    """Hard gate: target must be explicitly authorized."""
    if target is None:
        return True  # non-target intents (report, show findings) pass through
    authorized = load_scope()
    allowed = target in authorized
    _audit(
        "scope_check",
        target,
        "ALLOWED - target is in authorized scope" if allowed
        else "BLOCKED - target is NOT in authorized scope",
    )
    return allowed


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
            "Proceed only if you're certain this target is in your authorized scope."
        )
    if intent.risk == "active":
        return (
            f"{base}\n\n"
            "This actively probes the target (not just passive observation).\n\n"
            "Proceed with this operation?"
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
    # 1. Scope check — hard block, no override
    if intent.target and not check_scope(intent.target):
        print(f"\n[GUARDIAN] BLOCKED: '{intent.target}' is not in your authorized scope.")
        print("Add it first with: oposite scope add <target>\n")
        record_decision(intent, "blocked")
        return False

    # 2. Confirmation gate for active/intrusive operations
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
