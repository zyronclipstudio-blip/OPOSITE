"""Local, per-client MCP pairing and revocation for OPOSITE.

Pairing codes are short-lived and single-use. Client bearer tokens are
shown only once and stored as SHA-256 hashes in the user's private
~/.oposite directory. Every MCP call rechecks the token so revocation
takes effect without restarting the client.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
import secrets
import sys
import tempfile
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from engine import registry
from guardian import guardian
from guardian.protected_assets import is_protected_target

STORE_FILE = Path.home() / ".oposite" / "mcp_clients.json"
AUDIT_FILE = Path.home() / ".oposite" / "mcp_audit.log"
_FILE_MODE = 0o600
_DEFAULT_TTL_SECONDS = 300


class PairingError(Exception):
    """Pairing storage or authorization failed."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.isoformat()


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _load() -> dict[str, Any]:
    if not STORE_FILE.exists():
        return {"pending_codes": {}, "pending_approvals": {}, "clients": {}}
    try:
        data = json.loads(STORE_FILE.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PairingError("MCP authorization storage is invalid; access is blocked.") from exc
    if not isinstance(data, dict) or not isinstance(data.get("pending_codes"), dict) or not isinstance(data.get("clients"), dict):
        raise PairingError("MCP authorization storage has an invalid format; access is blocked.")
    data.setdefault("pending_approvals", {})
    if not isinstance(data["pending_approvals"], dict):
        raise PairingError("MCP approval storage has an invalid format; access is blocked.")
    return data


def _save(data: dict[str, Any]) -> None:
    try:
        STORE_FILE.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(STORE_FILE.parent, 0o700)
        except OSError:
            pass
        fd, temporary = tempfile.mkstemp(prefix=".mcp-clients-", suffix=".tmp", dir=str(STORE_FILE.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                if hasattr(os, "fchmod"):
                    os.fchmod(output.fileno(), _FILE_MODE)
                json.dump(data, output, indent=2)
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, STORE_FILE)
            try:
                os.chmod(STORE_FILE, _FILE_MODE)
            except OSError:
                pass
        except Exception:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
    except OSError as exc:
        raise PairingError("Could not safely save MCP authorization data.") from exc


def _parse_tools(value: str | None) -> list[str]:
    if value is None or value.strip() in ("", "*"):
        return ["*"]
    names = sorted(set(item.strip() for item in value.split(",") if item.strip()))
    unknown = [name for name in names if not registry.is_registered(name)]
    if unknown:
        raise PairingError("Unknown OPOSITE tool(s): " + ", ".join(unknown))
    if not names:
        raise PairingError("At least one tool is required, or use * for all tools.")
    return names


_STORE_THREAD_LOCK = threading.RLock()


@contextmanager
def _store_lock():
    """Serialize pairing and approval read-modify-write operations across threads and processes."""
    with _STORE_THREAD_LOCK:
        STORE_FILE.parent.mkdir(parents=True, exist_ok=True)
        lock_path = STORE_FILE.with_name(STORE_FILE.name + ".lock")
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.chmod(lock_path, 0o600)
            if os.name == "nt":
                import msvcrt

                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\\0")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def issue_code(label: str, ttl_seconds: int = _DEFAULT_TTL_SECONDS) -> str:
    label = str(label or "").strip()
    if not label or len(label) > 80:
        raise PairingError("Client label must contain 1 to 80 characters.")
    if isinstance(ttl_seconds, bool) or not 30 <= int(ttl_seconds) <= 900:
        raise PairingError("Pairing-code lifetime must be between 30 and 900 seconds.")
    with _store_lock():
        data = _load()
        now = _now()
        data["pending_codes"] = {
            key: item for key, item in data["pending_codes"].items()
            if isinstance(item, dict) and item.get("expires_at", "") > _stamp(now)
        }
        code = "OP-" + secrets.token_urlsafe(24)
        data["pending_codes"][_digest(code)] = {
            "label": label,
            "created_at": _stamp(now),
            "expires_at": _stamp(now + timedelta(seconds=int(ttl_seconds))),
        }
        _save(data)
    return code

def redeem_code(code: str, tools: str | None = None) -> tuple[str, dict[str, Any]]:
    code = str(code or "").strip()
    if not code:
        raise PairingError("A pairing code is required.")
    allowed_tools = _parse_tools(tools)
    with _store_lock():
        data = _load()
        record = data["pending_codes"].pop(_digest(code), None)
        if not isinstance(record, dict):
            raise PairingError("Pairing code is invalid, expired, or already used.")
        try:
            expires = datetime.fromisoformat(record["expires_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise PairingError("Pairing code record is invalid.") from exc
        if expires <= _now():
            _save(data)
            raise PairingError("Pairing code has expired. Generate a new code in OPOSITE.")
        client_id = uuid.uuid4().hex
        token = "opm_" + secrets.token_urlsafe(32)
        data["clients"][client_id] = {
            "label": record["label"],
            "token_hash": _digest(token),
            "allowed_tools": allowed_tools,
            "created_at": _stamp(_now()),
            "revoked_at": None,
        }
        _save(data)
    return token, {"client_id": client_id, "label": record["label"], "allowed_tools": allowed_tools}

def issue_approval(client_id: str, tool: str, target: str, ttl_seconds: int = 120) -> str:
    """Create a one-time approval for one paired client, tool, and exact scoped target."""
    client_id = str(client_id or "").strip()
    tool = str(tool or "").strip()
    target = str(target or "").strip()
    if not client_id or not tool or not target:
        raise PairingError("Client ID, tool, and exact target are required.")
    if isinstance(ttl_seconds, bool) or not 30 <= int(ttl_seconds) <= 300:
        raise PairingError("Approval lifetime must be between 30 and 300 seconds.")
    if not registry.is_registered(tool) or registry.is_paused(tool):
        raise PairingError("This OPOSITE tool is not available for MCP approval.")
    if is_protected_target(target):
        raise PairingError("Guardian permanently blocks this protected target.")
    try:
        if not guardian.check_scope(target):
            raise PairingError("Target is not in Guardian scope. Add it in OPOSITE first.")
    except guardian.ScopeError as exc:
        raise PairingError("Guardian scope storage is unavailable; approval is blocked.") from exc

    with _store_lock():
        data = _load()
        client = data["clients"].get(client_id)
        if not isinstance(client, dict) or client.get("revoked_at"):
            raise PairingError("Paired client was not found or has been revoked.")
        if not can_use_tool({"client_id": client_id, **client}, tool):
            raise PairingError("This client is not authorized for the requested OPOSITE tool.")
        now = _now()
        data["pending_approvals"] = {
            key: item for key, item in data["pending_approvals"].items()
            if isinstance(item, dict) and item.get("expires_at", "") > _stamp(now)
        }
        token = "opa_" + secrets.token_urlsafe(32)
        data["pending_approvals"][_digest(token)] = {
            "client_id": client_id,
            "tool": tool,
            "target_hash": _digest(target),
            "created_at": _stamp(now),
            "expires_at": _stamp(now + timedelta(seconds=int(ttl_seconds))),
        }
        _save(data)
    record_client_event(client_id, "approval_issued", tool, target)
    return token

def consume_approval(client_id: str, tool: str, target: str, token: str | None) -> None:
    """Consume a one-time approval only for its exact client, tool, and target."""
    if not token:
        raise PairingError("A one-time local approval token is required.")
    client_id = str(client_id or "").strip()
    tool = str(tool or "").strip()
    target = str(target or "").strip()
    with _store_lock():
        data = _load()
        key = _digest(str(token))
        record = data["pending_approvals"].get(key)
        if not isinstance(record, dict):
            raise PairingError("Approval token is invalid, expired, or already used.")
        try:
            expires = datetime.fromisoformat(record["expires_at"])
        except (KeyError, TypeError, ValueError) as exc:
            raise PairingError("Approval token record is invalid.") from exc
        if expires <= _now():
            data["pending_approvals"].pop(key, None)
            _save(data)
            raise PairingError("Approval token has expired. Approve the exact action again.")
        if record.get("client_id") != client_id or record.get("tool") != tool or not secrets.compare_digest(str(record.get("target_hash", "")), _digest(target)):
            raise PairingError("Approval token is bound to a different client, tool, or target.")
        client = data["clients"].get(client_id)
        if not isinstance(client, dict) or client.get("revoked_at"):
            raise PairingError("Paired client was revoked before this approval was used.")
        if not can_use_tool({"client_id": client_id, **client}, tool):
            raise PairingError("Client permission changed before this approval was used.")
        data["pending_approvals"].pop(key, None)
        _save(data)
    record_client_event(client_id, "approval_consumed", tool, target)

def authenticate(token: str | None) -> dict[str, Any]:
    if not token:
        raise PairingError("This MCP client is not paired. Authorize it in OPOSITE first.")
    token_hash = _digest(str(token))
    data = _load()
    for client_id, record in data["clients"].items():
        if not isinstance(record, dict):
            continue
        if secrets.compare_digest(str(record.get("token_hash", "")), token_hash):
            if record.get("revoked_at"):
                raise PairingError("This OPOSITE client connection has been revoked.")
            return {"client_id": client_id, **record}
    raise PairingError("MCP client token is invalid or has been revoked.")



def record_client_event(client_id: str, event: str, tool: str, target: str) -> None:
    """Append a client-attributed audit event without storing raw targets."""
    entry = {
        "timestamp": _stamp(_now()),
        "client_id": str(client_id)[:64],
        "event": str(event)[:48],
        "tool": str(tool)[:80],
        "target_fingerprint": _digest(str(target or ""))[:16],
    }
    payload = (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(AUDIT_FILE.parent, 0o700)
        except OSError:
            pass
        descriptor = os.open(str(AUDIT_FILE), os.O_CREAT | os.O_APPEND | os.O_WRONLY, _FILE_MODE)
        try:
            os.write(descriptor, payload)
        finally:
            os.close(descriptor)
        try:
            os.chmod(AUDIT_FILE, _FILE_MODE)
        except OSError:
            pass
    except OSError as exc:
        raise PairingError("MCP audit storage is unavailable; execution is blocked.") from exc

def can_use_tool(client: dict[str, Any], tool: str) -> bool:
    allowed = client.get("allowed_tools", [])
    return "*" in allowed or tool in allowed


def list_clients() -> list[dict[str, Any]]:
    data = _load()
    return [
        {
            "client_id": client_id,
            "label": record.get("label", "Unknown"),
            "allowed_tools": record.get("allowed_tools", []),
            "created_at": record.get("created_at"),
            "revoked_at": record.get("revoked_at"),
            "status": "revoked" if record.get("revoked_at") else "active",
        }
        for client_id, record in sorted(data["clients"].items())
        if isinstance(record, dict)
    ]


def revoke_client(client_id: str) -> None:
    with _store_lock():
        data = _load()
        record = data["clients"].get(str(client_id))
        if not isinstance(record, dict):
            raise PairingError("Client ID was not found.")
        if not record.get("revoked_at"):
            record["revoked_at"] = _stamp(_now())
            _save(data)

def set_client_tools(client_id: str, tools: str) -> list[str]:
    allowed = _parse_tools(tools)
    with _store_lock():
        data = _load()
        record = data["clients"].get(str(client_id))
        if not isinstance(record, dict):
            raise PairingError("Client ID was not found.")
        if record.get("revoked_at"):
            raise PairingError("Cannot change permissions for a revoked client.")
        record["allowed_tools"] = allowed
        _save(data)
    return allowed

def _client_environment(token: str, *, allow_active: bool = False) -> dict[str, str]:
    """Build the local MCP process environment with active access disabled by default."""
    environment = {"OPOSITE_MCP_TOKEN": token}
    if allow_active:
        environment["OPOSITE_MCP_ALLOW_ACTIVE"] = "true"
    return environment


def _main() -> int:
    parser = argparse.ArgumentParser(description="Manage OPOSITE AI-client pairing.")
    sub = parser.add_subparsers(dest="command", required=True)
    issue = sub.add_parser("issue", help="Generate a short-lived, one-time pairing code.")
    issue.add_argument("--client", required=True, help="Human-readable AI client label.")
    issue.add_argument("--ttl", type=int, default=_DEFAULT_TTL_SECONDS, help="Code lifetime in seconds (30-900).")
    authorize = sub.add_parser("authorize", help="Redeem a pairing code and print a client config.")
    authorize.add_argument("code")
    authorize.add_argument("--tools", default="*", help="Comma-separated tool names, or * for all.")
    authorize.add_argument("--client-format", choices=("claude-desktop", "cursor", "vscode", "claude-code", "generic"), default="generic", help="Generate the configuration shape for this MCP client.")
    authorize.add_argument("--server-executable", default="", help="Override the local MCP server executable path.")
    authorize.add_argument(
        "--allow-active",
        action="store_true",
        help="Enable active/intrusive tools; every call still requires an exact one-time approval token.",
    )
    approve = sub.add_parser("approve", help="Approve one exact active/intrusive MCP action for a paired client.")
    approve.add_argument("client_id")
    approve.add_argument("--tool", required=True, help="Exact OPOSITE registry tool name.")
    approve.add_argument("--target", required=True, help="Exact target already in Guardian scope.")
    approve.add_argument("--ttl", type=int, default=120, help="Approval lifetime in seconds (30-300).")
    sub.add_parser("list", help="List paired AI clients.")
    revoke = sub.add_parser("revoke", help="Revoke one AI-client connection.")
    revoke.add_argument("client_id")
    permissions = sub.add_parser("set-tools", help="Set one client's allowed OPOSITE tools.")
    permissions.add_argument("client_id")
    permissions.add_argument("--tools", required=True, help="Comma-separated tool names, or * for all.")
    args = parser.parse_args()
    try:
        if args.command == "issue":
            print(issue_code(args.client, args.ttl))
            print("Redeem it locally with: OPOSITE-MCP-Pair.exe authorize <CODE> (installed app) or python -m oposite_mcp.pairing authorize <CODE> (source checkout).")
            print("It expires soon and can only be used once.")
        elif args.command == "authorize":
            token, client = redeem_code(args.code, args.tools)
            if args.server_executable:
                server_command = str(Path(args.server_executable).expanduser().resolve())
                server_args = []
            elif getattr(sys, "frozen", False):
                bundled_server = Path(sys.executable).resolve().with_name("OPOSITE-MCP.exe")
                if not bundled_server.is_file():
                    raise PairingError("OPOSITE-MCP.exe is missing beside the pairing utility.")
                server_command = str(bundled_server)
                server_args = []
            else:
                server_command = sys.executable
                server_args = ["-m", "oposite_mcp.server"]
            client_env = _client_environment(token, allow_active=args.allow_active)
            server_entry = {"command": server_command, "args": server_args, "env": client_env}
            if args.client_format == "vscode":
                config = {"servers": {"oposite": {"type": "stdio", **server_entry}}}
            elif args.client_format == "claude-code":
                config = None
            else:
                config = {"mcpServers": {"oposite": server_entry}}
            print("Paired client:", client["label"])
            print("Client ID:", client["client_id"])
            print("Allowed tools:", ", ".join(client["allowed_tools"]))
            print("Client format:", args.client_format)
            print("Add this entry to your AI client's configuration. Merge it with existing entries; keep the token private:")
            if args.client_format == "claude-code":
                command_args = " ".join(server_args)
                active_env = " --env OPOSITE_MCP_ALLOW_ACTIVE=true" if args.allow_active else ""
                print(
                    f'claude mcp add --transport stdio --env OPOSITE_MCP_TOKEN={token}'
                    f'{active_env} oposite -- "{server_command}" {command_args}'.rstrip()
                )
            else:
                print(json.dumps(config, indent=2))
            if args.allow_active:
                print("Active operations are enabled for this client, but each active/intrusive call still needs a one-time approval token bound to the exact tool and target.")
            print("The token is shown once. Revoke this client if the configuration is exposed.")
        elif args.command == "approve":
            approval = issue_approval(args.client_id, args.tool, args.target, args.ttl)
            print("One-time approval token (shown once):")
            print(approval)
            print("It is bound to this client, tool, and exact target, and expires shortly.")
        elif args.command == "list":
            print(json.dumps(list_clients(), indent=2))
        elif args.command == "revoke":
            revoke_client(args.client_id)
            print("Client revoked.")
        elif args.command == "set-tools":
            print("Allowed tools:", ", ".join(set_client_tools(args.client_id, args.tools)))
        return 0
    except PairingError as exc:
        parser.exit(2, f"OPOSITE pairing error: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(_main())
