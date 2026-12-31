"""Deterministic, local diagnostics for OPOSITE's specialist agents.

These checks inspect the current installation and configuration only. They do
not run scanners, contact external services, install packages, or change scope.
"""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import platform
import shutil
import sys
from typing import Any, Mapping

from engine import registry
from engine.agent_command import AgentCommandCenter


_REPO_ROOT = Path(__file__).resolve().parents[1]


def _module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ModuleNotFoundError, ValueError):
        return False


def _runtime_audit(_payload: Mapping[str, Any]) -> dict[str, Any]:
    tools = registry.list_registered()
    binary_rows = []
    for tool in tools:
        binary = registry.binary_for(tool)
        if binary:
            binary_rows.append({
                "tool": tool,
                "binary": binary,
                "available": shutil.which(binary) is not None,
            })
    available = sum(1 for row in binary_rows if row["available"])
    return {
        "registered_tools": len(tools),
        "paused_tools": sum(1 for tool in tools if registry.is_paused(tool)),
        "tools_with_external_binaries": len(binary_rows),
        "binaries_available": available,
        "binaries_missing": len(binary_rows) - available,
        "availability_note": "Binary presence is not proof of functional runtime testing.",
        "binary_samples": binary_rows[:12],
    }


def _build_check(_payload: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "pyinstaller_available": _module_available("PyInstaller"),
        "docker_available": shutil.which("docker") is not None,
        "windows_build_script_present": (_REPO_ROOT / "build_exe.ps1").is_file(),
        "windows_build_workflow_present": (
            _REPO_ROOT / ".github" / "workflows" / "build-exe.yml"
        ).is_file(),
        "note": "Prerequisite inspection only; no build was started.",
    }


def _mcp_check(_payload: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "mcp_package_available": _module_available("mcp"),
        "local_mcp_server_present": (_REPO_ROOT / "backend" / "mcp_server.py").is_file(),
        "issuer_configured": bool(os.environ.get("OPOSITE_MCP_ISSUER_URL", "").strip()),
        "resource_configured": bool(os.environ.get("OPOSITE_MCP_RESOURCE_URL", "").strip()),
        "note": "Configuration inspection only; no network connection was attempted.",
    }


def _desktop_check(_payload: Mapping[str, Any]) -> dict[str, Any]:
    assets = _REPO_ROOT / "assets"
    return {
        "tkinter_available": _module_available("tkinter"),
        "platform": sys.platform,
        "app_icon_present": (assets / "icon.ico").is_file(),
        "logo_present": (assets / "logo_192.png").is_file(),
        "desktop_entrypoint_present": (_REPO_ROOT / "gui" / "oposite_gui.py").is_file(),
        "note": "Desktop prerequisite inspection only; no window was launched.",
    }


def _security_audit(_payload: Mapping[str, Any]) -> dict[str, Any]:
    from guardian import guardian
    from guardian import protected_assets

    checks = {
        "guardian_scope_gate_callable": callable(guardian.check_scope),
        "protected_target_gate_callable": callable(protected_assets.is_protected_target),
        "blocked_attempt_recorder_callable": callable(protected_assets.record_blocked_attempt),
        "tool_registry_nonempty": bool(registry.list_registered()),
    }
    return {
        "checks": checks,
        "passed": sum(1 for passed in checks.values() if passed),
        "total": len(checks),
        "note": "Import and wiring checks only; this is not a penetration test or security certification.",
    }


def create_local_agent_center(
    database_path: str | os.PathLike[str] | None = None,
    max_workers: int = 3,
) -> AgentCommandCenter:
    """Create the desktop's persistent local controller and register safe checks."""
    if database_path is None:
        database_path = Path.home() / ".oposite" / "agent_tasks.sqlite3"
    center = AgentCommandCenter(database_path, max_workers=max_workers)
    center.register_handler("runtime", "runtime_audit", _runtime_audit)
    center.register_handler("build", "build_check", _build_check)
    center.register_handler("mcp", "mcp_check", _mcp_check)
    center.register_handler("desktop", "desktop_check", _desktop_check)
    center.register_handler("security", "security_audit", _security_audit)

    def review_evidence(payload: Mapping[str, Any]) -> dict[str, Any]:
        task_ids = payload.get("task_ids", [])
        if not isinstance(task_ids, list) or len(task_ids) > 20:
            raise ValueError("task_ids must be a list containing at most 20 IDs")
        reviewed = []
        for task_id in task_ids:
            record = center.get_task(str(task_id))
            if record is None:
                reviewed.append({"task_id": str(task_id), "complete": False})
                continue
            complete = (
                record.status == "succeeded" and record.result is not None
            ) or (
                record.status == "failed" and bool(record.error)
            ) or record.status == "cancelled"
            reviewed.append({
                "task_id": record.task_id,
                "agent_id": record.agent_id,
                "status": record.status,
                "complete": complete,
            })
        return {
            "reviewed": len(reviewed),
            "complete": sum(1 for item in reviewed if item["complete"]),
            "all_complete": all(item["complete"] for item in reviewed),
            "items": reviewed,
            "note": "Evidence structure was checked; the truth of each worker's findings still requires human review.",
        }

    center.register_handler("verification", "evidence_review", review_evidence)
    return center
