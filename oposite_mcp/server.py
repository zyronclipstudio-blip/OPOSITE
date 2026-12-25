"""Local OPOSITE MCP server with per-client authentication and Guardian gates.

Each AI client receives a unique token from the local pairing CLI. Tokens
are checked on every call, so revocation and tool-level permission changes
take effect immediately without restarting the MCP client.
"""
from __future__ import annotations

import os
import shutil
from types import SimpleNamespace
from typing import Any

from mcp.server import MCPServer as FastMCP

from engine import registry
from gui import theme
from engine.adapters.base import LOCAL_ONLY_BINARIES
from guardian import guardian
from guardian.protected_assets import is_protected_target
from oposite_mcp import pairing
from parser import dictionary

mcp = FastMCP(
    "OPOSITE",
    instructions=(
        "OPOSITE provides local security tools. This connection must be "
        "paired and individually authorized. Only use targets explicitly "
        "saved in the user's OPOSITE Guardian scope. Never add scope on the "
        "user's behalf. For active or intrusive tools, obtain the user's "
        "explicit approval for the exact action and target before calling."
    ),
)

_PAUSED_TOOLS = {"phone_scan", "default_creds_scan"}
_CLIENT_TOKEN = os.environ.get("OPOSITE_MCP_TOKEN", "")
_RISK_RANK = {"passive": 0, "active": 1, "intrusive": 2}


def _risk_by_tool() -> dict[str, str]:
    risks: dict[str, str] = {}
    for _pattern, tool, _description, risk in getattr(dictionary, "_PATTERNS", []):
        if tool in registry._REGISTRY:
            previous = risks.get(tool, "passive")
            if _RISK_RANK.get(risk, 0) > _RISK_RANK.get(previous, 0):
                risks[tool] = risk
    return risks


_TOOL_RISKS = _risk_by_tool()


def _tier_unlocked(tool: str) -> bool:
    """Fail closed when this installation has not unlocked a tool tier."""
    tier = registry.tier_for(tool)
    if tier == "standard":
        return True
    try:
        return tier in theme.get_unlocked_tiers()
    except Exception:
        return False


def _request_human_approval(tool: str, target: str, risk: str) -> bool:
    """Ask the local Windows user to approve this exact MCP action.

    The AI client cannot answer this dialog or pass an approval flag. On
    systems without an interactive Windows desktop, approval fails closed.
    """
    if os.name != "nt":
        return False
    try:
        import ctypes

        safe_target = "".join(
            char if char.isprintable() else f"\\u{ord(char):04x}"
            for char in str(target)
        )[:1200]
        message = (
            "A locally paired AI assistant requested this OPOSITE operation.\n\n"
            f"Tool: {tool.replace('_', ' ')}\n"
            f"Risk: {risk.upper()}\n"
            f"Exact target: {safe_target}\n\n"
            "Only approve if you own this target or have explicit permission "
            "to test it, and this exact action is within your authorized scope.\n\n"
            "Choose No to cancel. The AI assistant cannot approve this dialog."
        )
        flags = 0x00000004 | 0x00000030 | 0x00000100 | 0x00010000 | 0x00040000
        result = ctypes.windll.user32.MessageBoxW(
            None, message, "OPOSITE - approve MCP action", flags
        )
        return result == 6
    except Exception:
        return False


def _client_for_call(tool: str | None = None) -> dict[str, Any]:
    client = pairing.authenticate(_CLIENT_TOKEN)
    if tool is not None and not pairing.can_use_tool(client, tool):
        raise pairing.PairingError(f"This AI client is not authorized to use OPOSITE tool '{tool}'.")
    return client


def _tool_description(tool: str) -> str:
    risk = _TOOL_RISKS.get(tool, "active")
    binary = registry.binary_for(tool)
    requirement = f" Requires local executable: {binary}." if binary else " Uses its registered Python adapter."
    gate = (
        " Before this active/intrusive operation runs, OPOSITE displays a "
        "Windows approval dialog containing this exact tool and target. "
        "Only the person at the Windows computer can approve it."
        if risk in ("active", "intrusive")
        else " Passive operation; the target must still be in Guardian scope."
    )
    return (
        f"Run OPOSITE {tool.replace('_', ' ')} against one exact target. "
        "This AI client must be individually paired and authorized for this tool. "
        "The target must already be present in the local OPOSITE Guardian scope."
        f"{requirement}{gate} No packages are installed automatically."
    )


def _run_tool(
    tool: str,
    target: str,
    client_token: str | None = None,
) -> dict[str, Any]:
    try:
        client = pairing.authenticate(client_token)
        if not pairing.can_use_tool(client, tool):
            pairing.record_client_event(client["client_id"], "tool_denied", tool, str(target or ""))
            return {"ok": False, "tool": tool, "error": "This AI client is not authorized to use this OPOSITE tool."}
        if not _tier_unlocked(tool):
            pairing.record_client_event(client["client_id"], "tier_denied", tool, str(target or ""))
            tier = registry.tier_for(tool)
            return {
                "ok": False,
                "tool": tool,
                "tier": tier,
                "error": f"This tool requires the OPOSITE {tier.replace('_', ' ').title()} tier. Unlock it in OPOSITE first.",
                "needs_tier": True,
            }
        pairing.record_client_event(client["client_id"], "tool_requested", tool, str(target or ""))
    except pairing.PairingError as exc:
        return {"ok": False, "tool": tool, "error": str(exc)}

    target = str(target or "").strip()
    if not target:
        return {"ok": False, "tool": tool, "client_id": client["client_id"], "error": "A target is required."}
    if tool in _PAUSED_TOOLS:
        return {"ok": False, "tool": tool, "client_id": client["client_id"], "error": "This tool is paused and unavailable."}
    if not registry.is_registered(tool):
        return {"ok": False, "tool": tool, "client_id": client["client_id"], "error": "This tool is not registered."}
    if is_protected_target(target):
        return {"ok": False, "tool": tool, "client_id": client["client_id"], "error": "Guardian blocked this protected target."}

    try:
        if not guardian.check_scope(target):
            return {
                "ok": False,
                "tool": tool,
                "client_id": client["client_id"],
                "error": "Target is not in OPOSITE Guardian scope. Add it in OPOSITE first; MCP cannot add scope.",
                "needs_scope": True,
            }
    except guardian.ScopeError as exc:
        return {"ok": False, "tool": tool, "client_id": client["client_id"], "error": str(exc)}

    risk = _TOOL_RISKS.get(tool, "active")
    intent = SimpleNamespace(
        tool=tool,
        target=target,
        description=f"Run OPOSITE {tool.replace('_', ' ')} against {target}",
    )
    if risk in ("active", "intrusive") and not _request_human_approval(tool, target, risk):
        try:
            guardian.record_decision(intent, "cancelled")
            pairing.record_client_event(client["client_id"], "tool_cancelled", tool, target)
        except Exception:
            return {
                "ok": False,
                "tool": tool,
                "client_id": client["client_id"],
                "error": "Approval was not received and the cancellation could not be safely audited. No tool was run.",
            }
        return {
            "ok": False,
            "tool": tool,
            "client_id": client["client_id"],
            "risk": risk,
            "error": "The operation was not approved in the OPOSITE Windows dialog. No tool was run.",
            "needs_confirmation": True,
        }

    try:
        guardian.record_decision(intent, "confirmed")
        pairing.record_client_event(client["client_id"], "tool_dispatched", tool, target)
        result = registry.run(tool, target)
        return {
            "ok": bool(result.ok),
            "tool": tool,
            "target": target,
            "client_id": client["client_id"],
            "risk": risk,
            "findings": result.findings,
            "error": result.error,
        }
    except guardian.ScopeError as exc:
        return {"ok": False, "tool": tool, "client_id": client["client_id"], "error": str(exc)}
    except Exception:
        return {
            "ok": False,
            "tool": tool,
            "client_id": client["client_id"],
            "error": "The tool failed unexpectedly. Check local OPOSITE diagnostics.",
        }


def _register_tool(tool_name: str) -> None:
    def run(target: str) -> dict[str, Any]:
        return _run_tool(tool_name, target, _CLIENT_TOKEN)

    run.__name__ = f"run_{tool_name}"
    mcp.tool(name=f"oposite_{tool_name}", description=_tool_description(tool_name))(run)


for _name in sorted(registry._REGISTRY):
    _register_tool(_name)


@mcp.tool(
    name="oposite_tool_health",
    description=(
        "List registered OPOSITE desktop tools and check whether required "
        "local executables are present. Requires an individually paired AI "
        "client. This checks availability, not whether a full scan succeeds."
    ),
)
def oposite_tool_health() -> dict[str, Any]:
    try:
        client = _client_for_call()
    except pairing.PairingError as exc:
        return {"error": str(exc), "authorized": False}
    tools = []
    for name in sorted(registry._REGISTRY):
        binary = registry.binary_for(name)
        tier = registry.tier_for(name)
        tier_unlocked = _tier_unlocked(name)
        if not tier_unlocked:
            status = "locked"
        elif name in _PAUSED_TOOLS:
            status = "paused"
        elif binary is None:
            status = "python_adapter"
        elif binary in LOCAL_ONLY_BINARIES:
            status = "available_local_only" if shutil.which(binary) else "missing_local_dependency"
        else:
            status = "available" if shutil.which(binary) else "missing_dependency"
        tools.append({
            "tool": name,
            "tier": tier,
            "tier_unlocked": tier_unlocked,
            "status": status,
            "binary": binary,
            "risk": _TOOL_RISKS.get(name, "active"),
            "authorized_for_client": pairing.can_use_tool(client, name) and tier_unlocked,
        })
    counts: dict[str, int] = {}
    for item in tools:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    return {
        "client_id": client["client_id"],
        "registered_tools": len(tools),
        "checked_tools": len(tools),
        "counts": counts,
        "tools": tools,
        "note": "Dependency presence is not an execution test. No tool was run.",
    }


@mcp.tool(
    name="oposite_scope_list",
    description=(
        "Show targets already authorized in this local OPOSITE installation. "
        "Requires an individually paired AI client. This is read-only."
    ),
)
def oposite_scope_list() -> dict[str, Any]:
    try:
        client = _client_for_call()
        return {"client_id": client["client_id"], "authorized_targets": guardian.load_scope()}
    except guardian.ScopeError as exc:
        return {"error": str(exc), "authorized_targets": []}
    except pairing.PairingError as exc:
        return {"error": str(exc), "authorized_targets": [], "authorized": False}


def main() -> None:
    """Start the authenticated MCP server over stdio for local AI clients."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
