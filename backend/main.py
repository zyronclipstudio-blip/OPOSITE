"""
OPOSITE web backend - first version.

This is what the website talks to so scans actually run server-side
instead of needing a Windows install. It reuses the exact same
parser/guardian/registry/installer/reporting code the desktop app
already uses - same plain-English understanding, same tool logic,
same explanations. Only the "how a person confirms things" part is
different, because an HTTP request can't block and wait for a
terminal y/N prompt the way the CLI does.

So every request is one of two kinds:
  - POST /api/parse   - "here's what you typed, what would you do?"
                         (no side effects, nothing runs yet)
  - POST /api/run     - "the person saw the preview and said go" -
                         this is the one that actually executes a tool

Per-visitor authorized-target scope now lives in Supabase
(oposite_web_sessions / oposite_authorized_targets), not a single
shared file - each website visitor gets their own random session_id
(generated client-side, stored in their browser), so one visitor's
authorized targets are never shared with, or polluted by, another's.

IMPORTANT - deliberately NOT done yet:
  - Active testing requires a session-bound permission attestation and
    a separate per-run confirmation. Bug-bounty scope is user-declared,
    not independently verified by OPOSITE.
  - There are no user accounts; sessions are anonymous.
  - Rate limiting uses an atomic database RPC, but it is not a substitute
    for user identity or bot protection.
  - The API remains publicly reachable; CORS is not authentication.
This is a hardened milestone, not a finished abuse-proof service.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import ipaddress
import tempfile
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from parser.dictionary import parse
from guardian.protected_assets import (
    is_protected_target, protected_target_message, record_blocked_attempt,
    is_non_public_ip_target, non_public_target_message,
)
from engine import registry, installer
from backend.mcp_server import mcp_server, mcp_http_app
from backend.mcp_oauth_server import router as mcp_oauth_router
from engine.adapters.base import LOCAL_ONLY_BINARIES
from reporting.formatter import format_result
from .workspace_uploads import (
    FILE_WORKSPACE_TOOLS,
    REPO_FILE_TOOLS,
    REMOTE_REPO_TOOLS,
    is_remote_repository_target,
    select_uploaded_target,
    write_uploaded_workspace,
)

PAUSED_TOOLS = registry.PAUSED_TOOLS

def _is_hosted_runtime() -> bool:
    return any(os.environ.get(name) for name in (
        "RAILWAY_ENVIRONMENT_NAME", "RAILWAY_PROJECT_ID", "VERCEL",
        "TOOLS_SERVICE_URL", "TOOLS_SERVICE_STANDARD_URL",
        "TOOLS_SERVICE_PRO_URL", "TOOLS_SERVICE_PRO_MAX_URL",
    ))


@asynccontextmanager
async def _app_lifespan(app):
    if mcp_http_app is not None:
        async with mcp_server.session_manager.run():
            yield
    else:
        yield


app = FastAPI(title="OPOSITE backend", lifespan=_app_lifespan)
app.include_router(mcp_oauth_router)
_MAX_RUN_REQUEST_BYTES = 30 * 1024 * 1024


class _RunBodyLimitMiddleware:
    """Enforce the run-body limit even when clients omit Content-Length."""

    def __init__(self, app, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("path") != "/api/run":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        raw_length = headers.get(b"content-length")
        if raw_length:
            try:
                if int(raw_length) > self.max_bytes:
                    await self._reject(send, 413)
                    return
            except ValueError:
                await self._reject(send, 400)
                return

        messages = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            total += len(message.get("body", b""))
            if total > self.max_bytes:
                await self._reject(send, 413)
                return
            messages.append(message)
            if not message.get("more_body", False):
                break

        index = 0

        async def replay_receive():
            nonlocal index
            if index < len(messages):
                message = messages[index]
                index += 1
                return message
            return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _reject(send, status_code: int):
        if status_code == 413:
            body = (
                b'{"ok":false,"message":"Run request is too large. '
                b'Uploaded files are limited to 20 MB total."}'
            )
        else:
            body = b'{"ok":false,"message":"Invalid Content-Length header."}'
        await send({
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body})


app.add_middleware(_RunBodyLimitMiddleware, max_bytes=_MAX_RUN_REQUEST_BYTES)


@app.middleware("http")
async def limit_run_request_size(request: Request, call_next):
    if request.url.path == "/api/run":
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > _MAX_RUN_REQUEST_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={"ok": False, "message": "Run request is too large. Uploaded files are limited to 20 MB total."},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "message": "Invalid Content-Length header."},
                )
    return await call_next(request)


_SUPABASE_URL = os.environ.get("SUPABASE_URL", "")
_SUPABASE_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")


class _SupabaseTable:
    """
    Minimal direct-REST-API client for one Postgres table, talking to
    Supabase's PostgREST endpoint ourselves instead of going through
    the `supabase` pip package.

    Why: Supabase's newer "secret API keys" (sb_secret_...) aren't
    JWTs, and the installed supabase-py client validates the key's
    shape expecting the old JWT-style service_role key - it rejects
    a real, working secret key as "Invalid API key" before ever
    making a request. Talking to PostgREST directly over HTTP sends
    the key exactly as Supabase's own docs say to (on the `apikey`
    and `Authorization` headers) and sidesteps that client-side
    validation entirely.
    """

    def __init__(self, base_url: str, api_key: str, table: str):
        self._url = f"{base_url}/rest/v1/{table}"
        self._headers = {
            "apikey": api_key,
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

    def insert(self, row: dict) -> list[dict]:
        resp = httpx.post(
            self._url, headers={**self._headers, "Prefer": "return=representation"},
            json=row, timeout=15,
        )
        resp.raise_for_status()
        return resp.json()

    def upsert(self, row: dict, on_conflict: str) -> list[dict]:
        resp = httpx.post(
            f"{self._url}?on_conflict={on_conflict}",
            headers={**self._headers, "Prefer": "resolution=merge-duplicates,return=representation"},
            json=row, timeout=15,
        )
        resp.raise_for_status()
        return resp.json()

    def select_match(self, select: str = "id", **filters) -> list[dict]:
        params = {"select": select, "limit": "1"}
        for key, value in filters.items():
            params[key] = f"eq.{value}"
        resp = httpx.get(self._url, headers=self._headers, params=params, timeout=15)
        resp.raise_for_status()
        return resp.json()

def _rate_limit_hit(key: str, limit: int, window_seconds: int) -> bool:
    """Atomically consume a rate-limit slot using the database advisory lock."""
    response = httpx.post(
        f"{_SUPABASE_URL}/rest/v1/rpc/rate_limit_hit",
        headers={
            "apikey": _SUPABASE_KEY,
            "Authorization": f"Bearer {_SUPABASE_KEY}",
            "Content-Type": "application/json",
        },
        json={
            "p_key": key,
            "p_max": limit,
            "p_window_seconds": window_seconds,
        },
        timeout=15,
    )
    response.raise_for_status()
    allowed = response.json()
    if not isinstance(allowed, bool):
        raise RuntimeError("Supabase returned an invalid rate-limit result.")
    return allowed


_supabase_configured = bool(_SUPABASE_URL and _SUPABASE_KEY)


def _table(name: str) -> _SupabaseTable:
    return _SupabaseTable(_SUPABASE_URL, _SUPABASE_KEY, name)


def _is_valid_session(session_id: str) -> bool:
    try:
        uuid.UUID(session_id)
    except (ValueError, TypeError, AttributeError):
        return False
    return True


def _session_exists(session_id: str) -> bool:
    """Require a session that was actually created and stored by this API."""
    if not _supabase_configured or not _is_valid_session(session_id):
        return False
    try:
        rows = _table("oposite_web_sessions").select_match(
            select="session_id", session_id=session_id
        )
        return len(rows) == 1
    except Exception:
        return False


_CREDENTIAL_PAIR_RE = re.compile(
    r"(?i)(?P<scheme>https?://)?(?P<user>[^:/@\s]+):"
    r"(?P<password>[^@/\s]+)@(?P<host>[^/\s?#]+)"
)
_SENSITIVE_VALUE_RE = re.compile(
    r"(?i)(\b(?:password|passwd|token|api[_-]?key|secret|authorization)\b"
    r"\s*[=:]\s*)([^\s,;&]+)"
)


def _has_embedded_credentials(target: str) -> bool:
    """Refuse credential-bearing targets until secure secret handling exists."""
    if _CREDENTIAL_PAIR_RE.search(target):
        return True
    try:
        parsed = urlsplit(target)
        return parsed.scheme in ("http", "https") and (
            parsed.username is not None or parsed.password is not None
        )
    except ValueError:
        return True


def _target_scope(target: str) -> str:
    """Remove embedded credentials before storing or authorizing a target."""
    match = _CREDENTIAL_PAIR_RE.search(target)
    if match:
        return (
            (match.group("scheme") or "")
            + match.group("host")
            + target[match.end("host"):]
        )

    # Handle URL userinfo with more unusual characters safely.
    try:
        parsed = urlsplit(target)
        if parsed.scheme in ("http", "https") and parsed.hostname and (
            parsed.username is not None or parsed.password is not None
        ):
            host = parsed.hostname
            if parsed.port:
                host = f"{host}:{parsed.port}"
            return urlunsplit((parsed.scheme, host, parsed.path, parsed.query, parsed.fragment))
    except ValueError:
        pass
    return target


def _redact_sensitive(value: str) -> str:
    """Redact credentials and common secret-valued fields from persisted text."""
    value = _CREDENTIAL_PAIR_RE.sub(
        lambda m: (m.group("scheme") or "") + m.group("user") + ":[REDACTED]@" + m.group("host"),
        value,
    )
    return _SENSITIVE_VALUE_RE.sub(r"\1[REDACTED]", value)


def _is_authorized(session_id: str, target: str) -> bool:
    """Require a session-bound authorization attestation for this exact target."""
    if not _session_exists(session_id):
        return False
    try:
        rows = _table("oposite_authorized_targets").select_match(
            select="verified,authorization_type,authorization_attested_at", session_id=session_id, target=_target_scope(target)
        )
        return (len(rows) == 1 and rows[0].get("verified") is True
                and rows[0].get("authorization_type") in {"asset", "bug_bounty", "client", "lab"}
                and bool(rows[0].get("authorization_attested_at")))
    except Exception:
        return False


def _rate_limit_response(
    request: Request,
    action: str,
    limit: int,
    window_seconds: int,
    session_id: str = "",
):
    """Consume a shared Supabase rate-limit hit; fail closed if storage fails."""
    if not _supabase_configured:
        return JSONResponse(
            status_code=503,
            content={"ok": False, "message": "Rate-limit storage is unavailable. Try again later."},
        )

    client_ip = request.client.host if request.client else "unknown"
    subject = f"session:{session_id}" if _is_valid_session(session_id) else f"client:{client_ip}"
    digest = hashlib.sha256(f"{action}:{subject}".encode("utf-8")).hexdigest()
    key = f"oposite:{action}:{digest}"
    now = datetime.now(timezone.utc)

    try:
        if not _rate_limit_hit(key, limit, window_seconds):
            return JSONResponse(
                status_code=429,
                content={"ok": False, "message": "Too many requests. Please slow down and try again."},
            )
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"ok": False, "message": "Rate-limit storage could not be reached. No tool was run."},
        )
    return None

# Only the real site (and local dev) may call this backend from a
# browser now that the site is actually wired up to it.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://oposite-site.vercel.app",
        "https://oposite-site-zyronclipstudio-blip.vercel.app",
        "https://oposite-site-git-main-zyronclipstudio-blip.vercel.app",
        "http://localhost:3000",
    ],
    # Permit deployment-specific previews for this Vercel project only.
    # CORS is not authentication; API session and authorization checks remain required.
    allow_origin_regex=r"^https://oposite-site-[a-z0-9-]+-zyronclipstudio-blip\.vercel\.app$",
    allow_methods=["*"],
    allow_headers=["*"],
)


class RequestIn(BaseModel):
    text: str = Field(min_length=1, max_length=4096)


class WorkspaceFileIn(BaseModel):
    path: str = Field(min_length=1, max_length=1024)
    content_base64: str = Field(min_length=1, max_length=28_000_000)


class RunIn(BaseModel):
    text: str = Field(min_length=1, max_length=4096)
    session_id: str = Field(default="", max_length=64)
    permission_confirmed: bool = False
    files: list[WorkspaceFileIn] = Field(default_factory=list, max_length=500)
    workspace_path: str | None = Field(default=None, max_length=1024)


class AuthorizeIn(BaseModel):
    session_id: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=2048)
    authorization_type: str = Field(min_length=1, max_length=32)
    authorization_reference: str | None = Field(default=None, max_length=2048)


class VerifyIn(BaseModel):
    session_id: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=2048)


class JobCancelIn(BaseModel):
    session_id: str = Field(min_length=1, max_length=64)


def _auto_confirm_install(prompt_text: str) -> bool:
    """Never install packages automatically in response to a public request."""
    return False


@app.get("/api/health")
def health():
    return {
        "ok": True,
        "supabase_configured": _supabase_configured,
        "durable_jobs_enabled": os.environ.get("OPOSITE_DURABLE_JOBS_ENABLED", "").lower() == "true",
    }


@app.post("/api/session")
def api_session(request: Request):
    """Create an anonymous session after applying an IP-scoped creation limit."""
    limited = _rate_limit_response(request, "session", limit=30, window_seconds=3600)
    if limited:
        return limited
    if not _supabase_configured:
        return {"ok": False, "message": "Session storage isn't configured on this server yet."}
    try:
        rows = _table("oposite_web_sessions").insert({})
        if not isinstance(rows, list) or len(rows) != 1:
            raise RuntimeError("Supabase returned an invalid session result.")
        session_id = rows[0].get("session_id")
        if not _is_valid_session(session_id):
            raise RuntimeError("Supabase returned an invalid session identifier.")
    except Exception:
        return {"ok": False, "message": "Could not create a session. Please try again later."}
    return {"ok": True, "session_id": session_id}


@app.post("/api/authorize")
def api_authorize(body: AuthorizeIn, request: Request):
    """Record an explicit, session-bound permission attestation for a target.

    DNS control is no longer required: bug-bounty researchers often cannot
    edit a programme asset's DNS. The user must identify the authorization
    basis and affirm that this exact target is in scope.
    """
    limited = _rate_limit_response(request, "authorize-ip", limit=30, window_seconds=3600)
    if limited:
        return limited
    if not _supabase_configured:
        return {"ok": False, "message": "Session storage isn't configured on this server yet."}
    if not _session_exists(body.session_id):
        return {"ok": False, "message": "This session is invalid or expired. Create a new session first."}
    limited = _rate_limit_response(
        request, "authorize", limit=10, window_seconds=3600, session_id=body.session_id
    )
    if limited:
        return limited
    if _has_embedded_credentials(body.target.strip()):
        return {"ok": False, "message": "Targets containing embedded usernames or passwords are not accepted. Remove credentials from the URL."}
    target = _target_scope(body.target.strip())
    if not target:
        return {"ok": False, "message": "No target given."}
    if is_non_public_ip_target(target):
        return {"ok": False, "blocked": True, "message": non_public_target_message()}
    if is_protected_target(target):
        record_blocked_attempt(target, "web_authorize")
        return {"ok": False, "blocked": True, "message": protected_target_message()}

    auth_type = body.authorization_type.strip().lower()
    if auth_type not in {"asset", "bug_bounty", "client", "lab"}:
        return {"ok": False, "message": "Choose your authorization basis: own asset, bug bounty, authorized client, or local lab."}
    reference = (body.authorization_reference or "").strip()
    if auth_type == "bug_bounty":
        if not reference:
            return {"ok": False, "message": "A bug-bounty programme URL or scope reference is required."}
        parsed_reference = urlsplit(reference)
        if parsed_reference.scheme not in {"http", "https"} or not parsed_reference.netloc:
            return {"ok": False, "message": "Enter a valid HTTPS or HTTP bug-bounty programme URL."}
    elif reference and len(reference) > 2048:
        return {"ok": False, "message": "Authorization reference is too long."}

    # This records the user's explicit permission claim, not independent
    # proof from the programme. Active tools still require a separate
    # per-run confirmation and all tool-specific safety checks remain.
    try:
        _table("oposite_authorized_targets").upsert(
            {
                "session_id": body.session_id,
                "target": target,
                "verification_token": None,
                "verify_method": "permission_attestation",
                "authorization_type": auth_type,
                "authorization_reference": reference or None,
                "authorization_attested_at": datetime.now(timezone.utc).isoformat(),
                "created_at": datetime.now(timezone.utc).isoformat(),
                "verified": True,
                "verified_at": datetime.now(timezone.utc).isoformat(),
            },
            on_conflict="session_id,target",
        )
    except Exception:
        return {"ok": False, "message": "Could not save the authorization record. Apply the authorization database migration and try again."}
    return {
        "ok": True,
        "authorized": True,
        "target": target,
        "authorization_type": auth_type,
        "message": "Authorization recorded for this session and target. Confirm each active scan before it runs.",
    }


@app.post("/api/verify")
def api_verify(body: VerifyIn, request: Request):
    """Verify control of a target domain using its per-session DNS TXT challenge."""
    limited = _rate_limit_response(request, "verify-ip", limit=30, window_seconds=3600)
    if limited:
        return limited
    if not _session_exists(body.session_id):
        return {"ok": False, "message": "This session is invalid or expired. Create a new session first."}
    limited = _rate_limit_response(
        request, "verify", limit=10, window_seconds=3600, session_id=body.session_id
    )
    if limited:
        return limited
    target = _target_scope(body.target.strip())
    if is_non_public_ip_target(target):
        return {"ok": False, "blocked": True, "message": non_public_target_message()}
    if is_protected_target(target):
        record_blocked_attempt(target, "web_verify")
        return {"ok": False, "blocked": True, "message": protected_target_message()}
    try:
        rows = _table("oposite_authorized_targets").select_match(
            select="verification_token,verified,verify_method,created_at",
            session_id=body.session_id,
            target=target,
        )
    except Exception:
        return {"ok": False, "message": "Could not load the verification challenge. Please try again."}
    if len(rows) != 1 or rows[0].get("verify_method") != "dns_txt":
        return {"ok": False, "message": "No DNS verification challenge exists for this target. Confirm the target again first."}
    if rows[0].get("verified") is True:
        return {"ok": True, "verified": True, "message": "This target is already verified."}
    created_at = rows[0].get("created_at")
    try:
        challenge_created = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return {"ok": False, "message": "The verification challenge is invalid. Start again."}
    if (datetime.now(timezone.utc) - challenge_created).total_seconds() > 3600:
        return {"ok": False, "message": "This DNS challenge expired. Confirm the target again to create a new one."}
    token_hash = rows[0].get("verification_token")
    parsed_target = urlsplit(target if "://" in target else f"//{target}")
    hostname = parsed_target.hostname
    if not token_hash or not hostname:
        return {"ok": False, "message": "The verification challenge is invalid. Start again."}
    verification_host = f"_oposite-verification.{hostname.rstrip('.')}"
    try:
        dns_response = httpx.get(
            "https://cloudflare-dns.com/dns-query",
            params={"name": verification_host, "type": "TXT"},
            headers={"accept": "application/dns-json"},
            timeout=8,
        )
        dns_response.raise_for_status()
        payload = dns_response.json()
        answers = payload.get("Answer", []) if isinstance(payload, dict) else []
        values = []
        for answer in answers:
            if answer.get("type") == 16 and isinstance(answer.get("data"), str):
                values.append(answer["data"].strip().strip('"'))
    except (httpx.HTTPError, ValueError):
        return {"ok": False, "message": "DNS verification lookup failed. Try again shortly."}
    if not any(
        hashlib.sha256(value.encode("utf-8")).hexdigest() == token_hash
        for value in values
    ):
        return {
            "ok": False,
            "verified": False,
            "message": f"The TXT record was not found yet. Publish {verification_host} with the exact value provided, wait for DNS propagation, then try again.",
        }
    try:
        _table("oposite_authorized_targets").upsert(
            {
                "session_id": body.session_id,
                "target": target,
                "verified": True,
                "verified_at": datetime.now(timezone.utc).isoformat(),
            },
            on_conflict="session_id,target",
        )
    except Exception:
        return {"ok": False, "message": "DNS was verified, but OPOSITE could not save the result. Try again."}
    return {"ok": True, "verified": True, "message": "Domain ownership verified for this session."}


@app.post("/api/parse")
def api_parse(body: RequestIn, request: Request):
    """Preview only - parsing is rate-limited and has no execution side effects."""
    limited = _rate_limit_response(request, "parse", limit=40, window_seconds=60)
    if limited:
        return limited
    intent = parse(body.text)

    if intent is None:
        return {
            "ok": False,
            "recognized": False,
            "message": "I didn't recognize that as something I can do yet. "
                       "Try phrasing it like \"check example.com for open ports\".",
        }

    if intent.tool in PAUSED_TOOLS:
        return {"ok": False, "recognized": True, "message": "This tool is paused and cannot currently be run."}
    if not registry.is_registered(intent.tool):
        return {
            "ok": False,
            "recognized": True,
            "message": f"\"{intent.description}\" is recognized, but isn't wired up to a tool yet.",
        }
    if intent.target and is_non_public_ip_target(intent.target):
        return {
            "ok": False, "recognized": True, "blocked": True,
            "message": non_public_target_message(),
        }
    if intent.target and is_protected_target(intent.target):
        record_blocked_attempt(intent.target, "web_parse")
        return {
            "ok": False, "recognized": True, "blocked": True,
            "message": protected_target_message(),
        }
    if intent.target and _has_embedded_credentials(intent.target):
        return {
            "ok": False,
            "recognized": True,
            "message": "Targets containing embedded usernames or passwords are not accepted. Remove credentials from the URL.",
        }

    return {
        "ok": True,
        "recognized": True,
        "tool": intent.tool,
        "target": intent.target,
        "description": intent.description,
        "risk": intent.risk,
        "needs_authorization": intent.risk in ("active", "intrusive"),
        "requires_upload": (
            intent.tool in FILE_WORKSPACE_TOOLS
            or (
                intent.tool in REPO_FILE_TOOLS
                and (
                    intent.tool not in REMOTE_REPO_TOOLS
                    or not is_remote_repository_target(intent.target or "")
                )
            )
        ),
        "local_only": registry.binary_for(intent.tool) in LOCAL_ONLY_BINARIES and _is_hosted_runtime(),
    }


@app.post("/api/jobs")
def api_create_job(body: RunIn, request: Request):
    """Validate and enqueue a durable job; workers execute it separately."""
    if os.environ.get("OPOSITE_DURABLE_JOBS_ENABLED", "").lower() != "true":
        return JSONResponse(status_code=503, content={"ok": False, "message": "Durable jobs are not enabled until the database migration and worker service are verified."})
    limited = _rate_limit_response(request, "jobs-ip", limit=30, window_seconds=60)
    if limited:
        return limited
    if not _session_exists(body.session_id):
        return JSONResponse(status_code=401, content={"ok": False, "message": "This session is invalid or expired. Create a new session first."})
    limited = _rate_limit_response(request, "jobs", limit=6, window_seconds=60, session_id=body.session_id)
    if limited:
        return limited

    intent = parse(body.text)
    if intent is None or not registry.is_registered(intent.tool):
        return {"ok": False, "message": "Nothing to queue. Re-check the request with /api/parse first."}
    if intent.tool in PAUSED_TOOLS:
        return {"ok": False, "message": "This tool is paused and cannot currently be run."}
    if intent.target and is_non_public_ip_target(intent.target):
        return {"ok": False, "blocked": True, "message": non_public_target_message()}
    if intent.target and is_protected_target(intent.target):
        record_blocked_attempt(intent.target, "web_job_enqueue")
        return {"ok": False, "blocked": True, "message": protected_target_message()}
    if intent.target and _has_embedded_credentials(intent.target):
        return {"ok": False, "message": "Targets containing embedded usernames or passwords are not accepted. Remove credentials from the URL."}
    if intent.risk in ("active", "intrusive"):
        if not body.permission_confirmed:
            return {"ok": False, "needs_permission_confirmation": True, "message": "Confirm that you own this target or have explicit permission before queueing this active check."}
        if not _is_authorized(body.session_id, intent.target):
            return {"ok": False, "needs_authorization": True, "message": "This target needs a recorded authorization basis for this session before the job can be queued."}

    if body.files or intent.tool in FILE_WORKSPACE_TOOLS or (
        intent.tool in REPO_FILE_TOOLS and not (
            intent.tool in REMOTE_REPO_TOOLS and is_remote_repository_target(intent.target or "")
        )
    ):
        return {"ok": False, "workspace_not_supported": True, "message": "Durable jobs do not support uploaded workspaces yet. Use the existing Run flow for this file-based task until workspace persistence is added."}

    if registry.binary_for(intent.tool) in LOCAL_ONLY_BINARIES and _is_hosted_runtime():
        return {"ok": False, "local_only": True, "message": "This tool requires local credentials or local machine resources and cannot run on OPOSITE hosted workers."}

    try:
        rows = _table("oposite_jobs").insert({
            "session_id": body.session_id,
            "request_text": _redact_sensitive(body.text),
            "permission_confirmed": body.permission_confirmed,
            "tool": intent.tool,
            "target": _target_scope(intent.target or ""),
            "status": "queued",
        })
        if not isinstance(rows, list) or len(rows) != 1 or not rows[0].get("job_id"):
            raise RuntimeError("Invalid job insert response")
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Job storage is unavailable. No tool was started."})

    job = rows[0]
    return {
        "ok": True,
        "job_id": job["job_id"],
        "status": job.get("status", "queued"),
        "tool": intent.tool,
        "target": intent.target,
        "description": intent.description,
        "created_at": job.get("created_at"),
    }


@app.get("/api/jobs/{job_id}")
def api_get_job(job_id: str, session_id: str, request: Request):
    """Return only a job owned by the supplied, valid browser session."""
    limited = _rate_limit_response(request, "job-status-ip", limit=180, window_seconds=60)
    if limited:
        return limited
    limited = _rate_limit_response(request, "job-status", limit=120, window_seconds=60, session_id=session_id)
    if limited:
        return limited
    if not _is_valid_session(session_id) or not _session_exists(session_id):
        return JSONResponse(status_code=401, content={"ok": False, "message": "This session is invalid or expired."})
    try:
        uuid.UUID(job_id)
    except (ValueError, TypeError, AttributeError):
        return JSONResponse(status_code=404, content={"ok": False, "message": "Job not found."})
    try:
        rows = httpx.get(
            f"{_SUPABASE_URL}/rest/v1/oposite_jobs",
            headers={"apikey": _SUPABASE_KEY, "Authorization": f"Bearer {_SUPABASE_KEY}"},
            params={"select": "job_id,tool,target,status,result,error_message,created_at,started_at,finished_at,updated_at,cancel_requested", "job_id": f"eq.{job_id}", "session_id": f"eq.{session_id}", "limit": "1"},
            timeout=15,
        )
        rows.raise_for_status()
        data = rows.json()
        if not data:
            return JSONResponse(status_code=404, content={"ok": False, "message": "Job not found."})
        return {"ok": True, "job": data[0]}
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Job status is temporarily unavailable."})


@app.post("/api/jobs/{job_id}/cancel")
def api_cancel_job(job_id: str, body: JobCancelIn, request: Request):
    """Cancel a queued job or signal its active worker to stop."""
    limited = _rate_limit_response(request, "job-cancel-ip", limit=30, window_seconds=60)
    if limited:
        return limited
    limited = _rate_limit_response(request, "job-cancel", limit=10, window_seconds=60, session_id=body.session_id)
    if limited:
        return limited
    if not _is_valid_session(body.session_id) or not _session_exists(body.session_id):
        return JSONResponse(status_code=401, content={"ok": False, "message": "This session is invalid or expired."})
    try:
        uuid.UUID(job_id)
    except (ValueError, TypeError, AttributeError):
        return JSONResponse(status_code=404, content={"ok": False, "message": "Job not found."})

    headers = {
        "apikey": _SUPABASE_KEY,
        "Authorization": f"Bearer {_SUPABASE_KEY}",
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }
    base = f"{_SUPABASE_URL}/rest/v1/oposite_jobs"
    try:
        # First atomically prevent a queued job from being claimed.
        response = httpx.patch(
            base,
            headers=headers,
            params={"job_id": f"eq.{job_id}", "session_id": f"eq.{body.session_id}", "status": "eq.queued"},
            json={"status": "cancelled", "cancel_requested": True, "finished_at": datetime.now(timezone.utc).isoformat(), "updated_at": datetime.now(timezone.utc).isoformat()},
            timeout=15,
        )
        response.raise_for_status()
        changed = response.json()
        if changed:
            return {"ok": True, "status": "cancelled"}

        # If already claimed, ask the owning worker to terminate its process.
        response = httpx.patch(
            base,
            headers=headers,
            params={"job_id": f"eq.{job_id}", "session_id": f"eq.{body.session_id}", "status": "eq.running"},
            json={"status": "cancelling", "cancel_requested": True, "updated_at": datetime.now(timezone.utc).isoformat()},
            timeout=15,
        )
        response.raise_for_status()
        changed = response.json()
        if changed:
            return {"ok": True, "status": "cancelling"}
        # Distinguish a terminal job from a job owned by another session.
        rows = httpx.get(
            base,
            headers=headers,
            params={"select": "status", "job_id": f"eq.{job_id}", "session_id": f"eq.{body.session_id}", "limit": "1"},
            timeout=15,
        )
        rows.raise_for_status()
        data = rows.json()
        if not data:
            return JSONResponse(status_code=404, content={"ok": False, "message": "Job not found."})
        return {"ok": True, "status": data[0]["status"], "message": "The job is already terminal or cannot be cancelled."}
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Cancellation could not be recorded. Check job status before retrying."})


@app.post("/api/run")
def api_run(body: RunIn, request: Request):
    """Execute a registered tool only for a real session and within its rate limit."""
    limited = _rate_limit_response(request, "run-ip", limit=30, window_seconds=60)
    if limited:
        return limited
    if not _session_exists(body.session_id):
        return {"ok": False, "message": "This session is invalid or expired. Create a new session first."}
    limited = _rate_limit_response(
        request, "run", limit=6, window_seconds=60, session_id=body.session_id
    )
    if limited:
        return limited
    intent = parse(body.text)

    if intent is None or not registry.is_registered(intent.tool):
        return {"ok": False, "message": "Nothing to run - re-check with /api/parse first."}
    if intent.tool in PAUSED_TOOLS:
        return {"ok": False, "message": "This tool is paused and cannot currently be run."}
    if intent.target and is_non_public_ip_target(intent.target):
        return {"ok": False, "blocked": True, "message": non_public_target_message()}
    if intent.target and is_protected_target(intent.target):
        record_blocked_attempt(intent.target, "web_run")
        return {"ok": False, "blocked": True, "message": protected_target_message()}
    if intent.target and _has_embedded_credentials(intent.target):
        return {"ok": False, "message": "Targets containing embedded usernames or passwords are not accepted. Remove credentials from the URL."}

    if intent.risk in ("active", "intrusive"):
        if not body.permission_confirmed:
            return {
                "ok": False,
                "needs_permission_confirmation": True,
                "message": "Before running an active or intrusive check, confirm that you own this target or have explicit permission to test it. Reply yes in OPOSITE.",
            }
        if not _is_authorized(body.session_id, intent.target):
            return {
                "ok": False,
                "needs_authorization": True,
                "message": f"This active check against {intent.target} requires a recorded authorization basis and your explicit permission. Choose your asset, bug-bounty programme, authorized client, or local lab, then retry.",
            }

    binary = registry.binary_for(intent.tool)
    if binary in LOCAL_ONLY_BINARIES and _is_hosted_runtime():
        return {"ok": False, "local_only": True, "message": "This tool requires local credentials or local machine resources and cannot run on OPOSITE hosted workers."}
    if binary:
        try:
            installed = installer.offer_install(binary, confirm_callback=_auto_confirm_install)
        except Exception as e:
            return {"ok": False, "message": "The server could not complete the tool availability check. Please try again later."}
        if not installed:
            return {"ok": False, "message": f"'{binary}' isn't available on this server right now."}

    try:
        if body.files:
            supported_upload_tools = FILE_WORKSPACE_TOOLS | REPO_FILE_TOOLS
            if intent.tool not in supported_upload_tools:
                return {
                    "ok": False,
                    "message": "File attachments are supported only for tools that analyze uploaded repositories, source code, dependencies, mobile packages, or hash files.",
                }
            with tempfile.TemporaryDirectory(prefix="oposite-upload-") as workspace_root:
                uploaded_paths, _uploaded_bytes = write_uploaded_workspace(body.files, workspace_root)
                target = select_uploaded_target(
                    intent.target, body.workspace_path, workspace_root, uploaded_paths
                )
                result = registry.run(intent.tool, target)
        elif intent.tool in FILE_WORKSPACE_TOOLS:
            return {
                "ok": False,
                "message": "This tool analyzes local files. Attach the project or file to the request, then run it again.",
            }
        elif intent.tool in REPO_FILE_TOOLS and not (
            intent.tool in REMOTE_REPO_TOOLS and is_remote_repository_target(intent.target or "")
        ):
            message = (
                "Gitleaks requires an uploaded local Git repository. Attach the repository folder; use TruffleHog for a remote Git URL."
                if intent.tool == "secret_scan"
                else "TruffleHog needs an uploaded local repository or a public Git/HTTP repository URL."
            )
            return {"ok": False, "message": message}
        else:
            result = registry.run(intent.tool, intent.target)
    except (ValueError, OSError) as e:
        return {"ok": False, "message": f"Uploaded workspace could not be prepared: {e}"}
    except Exception as e:
        return {"ok": False, "message": "The tool failed unexpectedly. No diagnostic details were exposed to the client."}

    if _supabase_configured and _is_valid_session(body.session_id):
        try:
            _table("oposite_run_log").insert({
                "session_id": body.session_id,
                "tool": intent.tool,
                "target": _target_scope(intent.target or ""),
                "raw_text": _redact_sensitive(body.text),
                "outcome": "completed" if result.ok else "error",
            })
        except Exception:
            pass  # logging is best-effort, never block a real result on it

    return {
        "ok": result.ok,
        "tool": intent.tool,
        "target": intent.target,
        "findings": result.findings,
        "error": result.error,
        # The website only ever reads `message` for a failed run (never
        # `error`), so without this every real failure reason - a tool
        # crashing, a bad flag, a missing binary, a timeout - was being
        # swallowed and shown to visitors as a generic
        # "Something went wrong running that." This is what made ~20
        # unrelated tools all look like the same mystery failure.
        "message": result.error if not result.ok else None,
        "formatted": format_result(result),
    }

# Mount MCP before the static site catch-all. The endpoint remains disabled unless
# OPOSITE_MCP_ENABLED=true and an explicit OPOSITE_MCP_ALLOWED_HOSTS allowlist exists.
if mcp_http_app is not None:
    app.mount("/mcp", mcp_http_app)


# Serve the statically-exported Next.js website from this same Railway service.
# API routes above take precedence; all remaining paths/assets are served here.
_SITE_EXPORT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "site-out")
if os.path.isdir(_SITE_EXPORT_DIR):
    app.mount("/", StaticFiles(directory=_SITE_EXPORT_DIR, html=True), name="site")
