"""Local, read-only OPOSITE MCP server for Kali package discovery."""
from __future__ import annotations

import os

os.environ["OPOSITE_LOCAL_ONLY"] = "1"

from mcp.server import MCPServer as FastMCP

from engine.kali_catalog import KaliCatalogError, KaliPackageCatalog
from engine.kali_environment import inspect_environment
from guardian import guardian
from oposite_mcp import pairing

_CLIENT_TOKEN = os.environ.get("OPOSITE_MCP_TOKEN", "")
_VALID_TIERS = {"all", "standard", "pro", "pro_max"}

mcp = FastMCP(
    "OPOSITE",
    instructions=(
        "Local read-only access only. You can inspect WSL2/Kali readiness, "
        "list packages from local Kali APT metadata, and read saved authorized "
        "scope. You cannot install packages, modify scope, run scanners, or "
        "execute shell commands."
    ),
)


def _client_for(scope: str):
    try:
        return pairing.require_scope(_CLIENT_TOKEN, scope)
    except pairing.PairingError as exc:
        return {"error": str(exc)}


@mcp.tool()
def oposite_environment_status() -> dict:
    """Read local WSL2 and Kali Linux readiness."""
    client = _client_for("oposite:status:read")
    if "error" in client:
        return {"ok": False, "message": client["error"]}
    environment = inspect_environment()
    return {
        "ok": True,
        "client_id": client["client_id"],
        "supported": environment.supported,
        "wsl_available": environment.wsl_available,
        "kali_installed": environment.kali_installed,
        "kali_wsl_version": environment.kali_wsl_version,
        "ready": environment.kali_installed and environment.kali_wsl_version == 2,
        "summary": environment.summary,
        "detail": environment.detail,
    }


@mcp.tool()
def oposite_list_kali_packages(tier: str = "all", search: str = "") -> dict:
    """List offensive packages discovered from local Kali APT metadata."""
    client = _client_for("oposite:catalog:read")
    if "error" in client:
        return {"ok": False, "message": client["error"]}
    clean_tier = str(tier or "all").strip().lower()
    clean_search = str(search or "").strip().casefold()
    if clean_tier not in _VALID_TIERS or len(clean_search) > 120:
        return {"ok": False, "message": "Choose a valid tier and a search phrase up to 120 characters."}
    environment = inspect_environment()
    if not environment.kali_installed or environment.kali_wsl_version != 2:
        return {
            "ok": False,
            "message": f"{environment.summary}: {environment.detail}",
            "ready": False,
        }
    try:
        catalogue = KaliPackageCatalog()
        tools = catalogue.discover()
        installed = catalogue.installed_packages()
    except KaliCatalogError as exc:
        return {"ok": False, "message": str(exc), "ready": True}
    rows = []
    for tool in tools:
        if clean_tier != "all" and tool.tier != clean_tier:
            continue
        haystack = " ".join((tool.package, tool.name, tool.description, tool.category)).casefold()
        if clean_search and clean_search not in haystack:
            continue
        rows.append({
            "package": tool.package,
            "name": tool.name,
            "description": tool.description,
            "category": tool.category,
            "tier": tool.tier,
            "version": tool.version,
            "homepage": tool.homepage,
            "installed": tool.package in installed,
        })
    return {
        "ok": True,
        "client_id": client["client_id"],
        "count": len(rows),
        "tier": clean_tier,
        "packages": rows,
        "execution_available": False,
    }


@mcp.tool()
def oposite_authorized_scope() -> dict:
    """Read saved authorized targets; this tool cannot modify authorization."""
    client = _client_for("oposite:scope:read")
    if "error" in client:
        return {"ok": False, "message": client["error"]}
    try:
        targets = guardian.load_scope()
    except guardian.ScopeError as exc:
        return {"ok": False, "message": str(exc), "authorized_targets": []}
    return {
        "ok": True,
        "client_id": client["client_id"],
        "authorized_targets": targets,
        "note": "Read-only scope listing; this MCP connection cannot add or remove targets.",
    }


def main() -> None:
    """Start the authenticated local MCP server over stdio."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
