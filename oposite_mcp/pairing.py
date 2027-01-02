"""Local MCP pairing with hashed tokens and read-only scopes."""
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

STORE_FILE = Path.home() / ".oposite" / "mcp_clients.json"
AUDIT_FILE = Path.home() / ".oposite" / "mcp_audit.log"
FILE_MODE = 0o600
DEFAULT_TTL_SECONDS = 300
ALLOWED_SCOPES = frozenset({
    "oposite:status:read",
    "oposite:catalog:read",
    "oposite:scope:read",
})
DEFAULT_SCOPES = ("oposite:status:read", "oposite:catalog:read")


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
        return {"pending_codes": {}, "clients": {}}
    try:
        data = json.loads(STORE_FILE.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PairingError("MCP pairing storage is invalid; access is blocked.") from exc
    if not isinstance(data, dict):
        raise PairingError("MCP pairing storage has an invalid format; access is blocked.")
    pending = data.get("pending_codes", {})
    clients = data.get("clients", {})
    if not isinstance(pending, dict) or not isinstance(clients, dict):
        raise PairingError("MCP pairing storage has an invalid format; access is blocked.")
    for record in clients.values():
        if not isinstance(record, dict):
            raise PairingError("MCP client record has an invalid format; access is blocked.")
        if "allowed_scopes" not in record:
            record["allowed_scopes"] = list(DEFAULT_SCOPES)
        scopes = record["allowed_scopes"]
        if not isinstance(scopes, list) or any(scope not in ALLOWED_SCOPES for scope in scopes):
            raise PairingError("MCP client permissions have an invalid format; access is blocked.")
        record.pop("allowed_tools", None)
    data.pop("pending_approvals", None)
    data["pending_codes"] = pending
    data["clients"] = clients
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
                    os.fchmod(output.fileno(), FILE_MODE)
                json.dump(data, output, indent=2)
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, STORE_FILE)
            try:
                os.chmod(STORE_FILE, FILE_MODE)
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


_THREAD_LOCK = threading.RLock()


@contextmanager
def _store_lock():
    with _THREAD_LOCK:
        STORE_FILE.parent.mkdir(parents=True, exist_ok=True)
        lock_path = STORE_FILE.with_name(STORE_FILE.name + ".lock")
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, FILE_MODE)
        try:
            os.chmod(lock_path, FILE_MODE)
            if os.name == "nt":
                import msvcrt
                if os.fstat(descriptor).st_size == 0:
                    os.write(descriptor, b"\0")
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_LOCK, 1)
                try:
                    yield
                finally:
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


def _parse_scopes(value: str | None) -> list[str]:
    if value is None or not str(value).strip():
        return list(DEFAULT_SCOPES)
    requested = sorted(set(part.strip() for part in str(value).split(",") if part.strip()))
    if requested == ["*"]:
        return sorted(ALLOWED_SCOPES)
    if not requested or "*" in requested:
        raise PairingError("Choose one or more read-only MCP scopes.")
    unknown = [scope for scope in requested if scope not in ALLOWED_SCOPES]
    if unknown:
        raise PairingError("Unsupported MCP scope(s): " + ", ".join(unknown))
    return requested


def issue_code(label: str, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> str:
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


def redeem_code(code: str, scopes: str | None = None) -> tuple[str, dict[str, Any]]:
    code = str(code or "").strip()
    if not code:
        raise PairingError("A pairing code is required.")
    allowed_scopes = _parse_scopes(scopes)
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
            "allowed_scopes": allowed_scopes,
            "created_at": _stamp(_now()),
            "revoked_at": None,
        }
        _save(data)
    record_client_event(client_id, "paired")
    return token, {"client_id": client_id, "label": record["label"], "allowed_scopes": allowed_scopes}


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


def can_use_scope(client: dict[str, Any], scope: str) -> bool:
    return scope in client.get("allowed_scopes", [])


def require_scope(token: str | None, scope: str) -> dict[str, Any]:
    client = authenticate(token)
    if scope not in ALLOWED_SCOPES or not can_use_scope(client, scope):
        raise PairingError("This MCP client has not been granted that read permission.")
    return client


def record_client_event(client_id: str, event: str) -> None:
    entry = {"timestamp": _stamp(_now()), "client_id": str(client_id)[:64], "event": str(event)[:48]}
    payload = (json.dumps(entry, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(AUDIT_FILE.parent, 0o700)
        except OSError:
            pass
        descriptor = os.open(str(AUDIT_FILE), os.O_CREAT | os.O_APPEND | os.O_WRONLY, FILE_MODE)
        try:
            os.write(descriptor, payload)
        finally:
            os.close(descriptor)
        try:
            os.chmod(AUDIT_FILE, FILE_MODE)
        except OSError:
            pass
    except OSError as exc:
        raise PairingError("MCP audit storage is unavailable; access is blocked.") from exc


def list_clients() -> list[dict[str, Any]]:
    data = _load()
    return [
        {
            "client_id": client_id,
            "label": record.get("label", "Unknown"),
            "allowed_scopes": record.get("allowed_scopes", []),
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
    record_client_event(str(client_id), "revoked")


def set_client_scopes(client_id: str, scopes: str) -> list[str]:
    allowed = _parse_scopes(scopes)
    with _store_lock():
        data = _load()
        record = data["clients"].get(str(client_id))
        if not isinstance(record, dict):
            raise PairingError("Client ID was not found.")
        if record.get("revoked_at"):
            raise PairingError("Cannot change permissions for a revoked client.")
        record["allowed_scopes"] = allowed
        _save(data)
    record_client_event(str(client_id), "permissions_changed")
    return allowed


def _main() -> int:
    parser = argparse.ArgumentParser(description="Manage read-only OPOSITE local MCP pairing.")
    sub = parser.add_subparsers(dest="command", required=True)
    issue = sub.add_parser("issue", help="Generate a short-lived, one-time pairing code.")
    issue.add_argument("--client", required=True, help="Human-readable AI client label.")
    issue.add_argument("--ttl", type=int, default=DEFAULT_TTL_SECONDS, help="Code lifetime in seconds (30-900).")
    authorize = sub.add_parser("authorize", help="Redeem a pairing code and print a local client config.")
    authorize.add_argument("code")
    authorize.add_argument("--scopes", default=",".join(DEFAULT_SCOPES), help="Comma-separated read-only scopes.")
    authorize.add_argument("--client-format", choices=("claude-desktop", "cursor", "vscode", "claude-code", "generic"), default="generic")
    authorize.add_argument("--server-executable", default="", help="Override local MCP server executable path.")
    sub.add_parser("list", help="List paired AI clients.")
    revoke = sub.add_parser("revoke", help="Revoke one AI-client connection.")
    revoke.add_argument("client_id")
    permissions = sub.add_parser("set-scopes", help="Set one client's read-only MCP scopes.")
    permissions.add_argument("client_id")
    permissions.add_argument("--scopes", required=True, help="Comma-separated read-only scopes.")
    args = parser.parse_args()
    try:
        if args.command == "issue":
            print(issue_code(args.client, args.ttl))
            print("Redeem this code with OPOSITE-MCP-Pair.exe authorize <CODE>.")
        elif args.command == "authorize":
            token, client = redeem_code(args.code, args.scopes)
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
            entry = {"command": server_command, "args": server_args, "env": {"OPOSITE_MCP_TOKEN": token}}
            if args.client_format == "vscode":
                config = {"servers": {"oposite": {"type": "stdio", **entry}}}
            elif args.client_format == "claude-code":
                config = None
            else:
                config = {"mcpServers": {"oposite": entry}}
            print("Paired client:", client["label"])
            print("Client ID:", client["client_id"])
            print("Read-only permissions:", ", ".join(client["allowed_scopes"]))
            if args.client_format == "claude-code":
                command_args = " ".join(server_args)
                print(f'claude mcp add --transport stdio --env OPOSITE_MCP_TOKEN={token} oposite -- "{server_command}" {command_args}'.rstrip())
            else:
                print("Merge this entry into your AI client's configuration; keep the token private:")
                print(json.dumps(config, indent=2))
            print("The token is shown once. Revoke this client if the configuration is exposed.")
        elif args.command == "list":
            print(json.dumps(list_clients(), indent=2))
        elif args.command == "revoke":
            revoke_client(args.client_id)
            print("Client revoked.")
        elif args.command == "set-scopes":
            print("Read-only permissions:", ", ".join(set_client_scopes(args.client_id, args.scopes)))
        return 0
    except PairingError as exc:
        parser.exit(2, f"OPOSITE pairing error: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(_main())
