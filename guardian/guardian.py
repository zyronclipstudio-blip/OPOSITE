"""
Guardian — OPOSITE's independent safety/control subsystem.

Guardian is a fail-closed policy gate. It never runs tools itself.
It validates local authorized scope, applies the permanent OPOSITE
protected-asset deny rule, requires confirmation for active operations,
and writes pseudonymous audit records.

The web backend and remote worker also enforce protected-asset and
authorization checks independently; this module is not a replacement
for those server-side controls.
"""

import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from guardian.protected_assets import is_protected_target

SCOPE_FILE = Path.home() / ".oposite" / "scope.json"
AUDIT_LOG = Path.home() / ".oposite" / "audit.log"
_FILE_MODE = 0o600


class ScopeError(Exception):
    """Scope storage is invalid or cannot be safely read/written."""


def _fingerprint(value) -> str:
    return hashlib.sha256(str(value or "").encode("utf-8")).hexdigest()[:16]


def _ensure_storage():
    try:
        SCOPE_FILE.parent.mkdir(parents=True, exist_ok=True)
        if not SCOPE_FILE.exists():
            _write_scope({"authorized_targets": []})
        if not AUDIT_LOG.exists():
            descriptor = os.open(str(AUDIT_LOG), os.O_CREAT | os.O_APPEND | os.O_WRONLY, _FILE_MODE)
            os.close(descriptor)
        try:
            os.chmod(SCOPE_FILE, _FILE_MODE)
            os.chmod(AUDIT_LOG, _FILE_MODE)
        except OSError:
            # Windows may not implement POSIX permission bits. The files
            # remain in the user's private application-data directory.
            pass
    except OSError as exc:
        raise ScopeError("Guardian storage is unavailable; execution is blocked.") from exc


def _read_scope_data() -> dict:
    _ensure_storage()
    try:
        data = json.loads(SCOPE_FILE.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ScopeError("Guardian scope storage is invalid; repair it before running tools.") from exc
    targets = data.get("authorized_targets") if isinstance(data, dict) else None
    if not isinstance(targets, list) or any(
        not isinstance(target, str) or not target.strip() for target in targets
    ):
        raise ScopeError("Guardian scope storage has an invalid format; execution is blocked.")
    return {"authorized_targets": list(dict.fromkeys(targets))}


def _write_scope(data: dict):
    """Atomically replace scope data so a crash cannot leave partial JSON."""
    SCOPE_FILE.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_path = tempfile.mkstemp(
        prefix=".scope-", suffix=".tmp", dir=str(SCOPE_FILE.parent)
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            if hasattr(os, "fchmod"):
                os.fchmod(output.fileno(), _FILE_MODE)
            json.dump(data, output, indent=2)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_path, SCOPE_FILE)
        try:
            os.chmod(SCOPE_FILE, _FILE_MODE)
        except OSError:
            pass
    except OSError as exc:
        try:
            os.unlink(temporary_path)
        except OSError:
            pass
        raise ScopeError("Guardian could not safely save authorized scope.") from exc


def load_scope() -> list[str]:
    return _read_scope_data()["authorized_targets"]


def add_to_scope(target: str):
    target = str(target or "").strip()
    if not target:
        raise ScopeError("A non-empty target is required.")
    if is_protected_target(target):
        _audit("scope_add_blocked", target, "protected OPOSITE asset")
        raise ScopeError("OPOSITE infrastructure is permanently excluded from authorized scope.")
    data = _read_scope_data()
    if target not in data["authorized_targets"]:
        data["authorized_targets"].append(target)
        _write_scope(data)
    _audit("scope_add", target, "target added to authorized scope")


def remove_from_scope(target: str):
    data = _read_scope_data()
    if target in data["authorized_targets"]:
        data["authorized_targets"].remove(target)
        _write_scope(data)
    _audit("scope_remove", target, "target removed from authorized scope")


def _audit(event: str, target: str, detail: str):
    """Append a pseudonymous record; raw targets and descriptions stay out of logs."""
    _ensure_storage()
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": str(event)[:48],
        "target_fingerprint": _fingerprint(target),
        "detail_fingerprint": _fingerprint(detail),
    }
    payload = (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        descriptor = os.open(str(AUDIT_LOG), os.O_APPEND | os.O_WRONLY, _FILE_MODE)
        try:
            os.write(descriptor, payload)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise ScopeError("Guardian audit storage is unavailable; execution is blocked.") from exc


def check_scope(target: str | None) -> bool:
    """Hard gate: target must be in scope and must never be OPOSITE infrastructure."""
    if target is None:
        return True  # non-target intents (for example, viewing a report)
    target = str(target).strip()
    if not target or is_protected_target(target):
        _audit("scope_check_blocked", target, "empty or protected target")
        return False
    authorized = load_scope()
    allowed = target in authorized
    _audit("scope_check", target, "allowed" if allowed else "blocked_not_in_scope")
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
    """Return a risk-scaled confirmation prompt."""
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
    """Record a decision without persisting raw target or command text."""
    _audit(decision, intent.target or "n/a", intent.description)


def gate(intent, confirm_callback, *, skip_scope: bool = False) -> bool:
    """Fail closed unless required scope, audit storage, and human approval pass.

    skip_scope is reserved for local workspace operations whose target is a
    local path or local Docker image, not a remote asset or website.
    """
    target = getattr(intent, "target", None)
    if requires_confirmation(intent) and not str(target or "").strip():
        _audit("blocked_missing_target", "n/a", getattr(intent, "description", ""))
        return False
    # Local-path tools may skip domain scope, but never the protected-asset deny rule.
    if target and is_protected_target(target):
        _audit("scope_check_blocked", target, "protected target")
        print(f"\n[GUARDIAN] BLOCKED: '{target}' is a protected OPOSITE asset.")
        record_decision(intent, "blocked")
        return False
    if target and not skip_scope and not check_scope(target):
        print(f"\n[GUARDIAN] BLOCKED: '{target}' is not in your authorized scope.")
        print("Add it first with: oposite scope add <target>\n")
        record_decision(intent, "blocked")
        return False

    if requires_confirmation(intent):
        print("\n" + preview(intent))
        proceed = confirm_callback(intent)
        if not proceed:
            record_decision(intent, "cancelled")
            return False
        record_decision(intent, "confirmed")
        return True

    record_decision(intent, "confirmed")
    return True
