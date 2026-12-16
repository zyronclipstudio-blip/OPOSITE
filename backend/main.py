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

IMPORTANT - deliberately NOT done yet, and the site must not claim
otherwise until it's true:
  - No real ownership verification behind "authorize this target" -
    it's still self-declared (same honor-system model the desktop
    app already uses), just no longer a single file shared by every
    visitor. A DNS-record-style ownership check is a real further
    step, not done yet.
  - No login/accounts - a session is anonymous and tied to whatever
    browser generated it.
  - No abuse/rate limiting beyond each tool's own built-in timeout.
  - No auth on the API itself. Anyone who can reach this URL can ask
    it to run a tool (though every active/intrusive one still needs
    a matching authorized-target record for that session first).
This is a working milestone to build further hardening on, not a
finished, abuse-proof public service yet.
"""

from __future__ import annotations

import os
import traceback
import uuid

import httpx
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from parser.dictionary import parse
from engine import registry, installer
from reporting.formatter import format_result

app = FastAPI(title="OPOSITE backend")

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

    def select_match(self, **filters) -> list[dict]:
        params = {"select": "id", "limit": "1"}
        for key, value in filters.items():
            params[key] = f"eq.{value}"
        resp = httpx.get(self._url, headers=self._headers, params=params, timeout=15)
        resp.raise_for_status()
        return resp.json()


_supabase_configured = bool(_SUPABASE_URL and _SUPABASE_KEY)


def _table(name: str) -> _SupabaseTable:
    return _SupabaseTable(_SUPABASE_URL, _SUPABASE_KEY, name)


def _is_valid_session(session_id: str) -> bool:
    try:
        uuid.UUID(session_id)
    except (ValueError, TypeError, AttributeError):
        return False
    return True


def _is_authorized(session_id: str, target: str) -> bool:
    """Checks Supabase for a per-session authorized-target record.
    If Supabase isn't configured (e.g. running locally without the
    env vars set), fails CLOSED - no silent "everything's allowed"
    fallback for an active/intrusive check."""
    if not _supabase_configured or not session_id or not _is_valid_session(session_id):
        return False
    try:
        rows = _table("oposite_authorized_targets").select_match(
            session_id=session_id, target=target
        )
        return len(rows) > 0
    except Exception:
        return False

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
    allow_methods=["*"],
    allow_headers=["*"],
)


class RequestIn(BaseModel):
    text: str


class RunIn(BaseModel):
    text: str
    session_id: str = ""


class AuthorizeIn(BaseModel):
    session_id: str
    target: str


def _auto_confirm_install(prompt_text: str) -> bool:
    """
    There's no human at a terminal on a server - if a tool genuinely
    needs installing to answer a request, that's a one-time setup
    cost this server should just absorb, not something to ask a web
    visitor to approve.
    """
    return True


@app.get("/api/health")
def health():
    return {"ok": True, "supabase_configured": _supabase_configured}


@app.post("/api/session")
def api_session():
    """Call once per browser (first visit) - creates a new anonymous
    session row and hands back its id for the browser to remember."""
    if not _supabase_configured:
        return {"ok": False, "message": "Session storage isn't configured on this server yet."}
    try:
        rows = _table("oposite_web_sessions").insert({})
    except httpx.HTTPStatusError as e:
        return {"ok": False, "message": f"Couldn't create a session: {e.response.text}"}
    return {"ok": True, "session_id": rows[0]["session_id"]}


@app.post("/api/authorize")
def api_authorize(body: AuthorizeIn):
    """Self-declared: 'I own or have explicit permission to test this
    target.' Same honor-system model the desktop app already uses -
    just recorded per-session now instead of in one shared file."""
    if not _supabase_configured:
        return {"ok": False, "message": "Session storage isn't configured on this server yet."}
    if not _is_valid_session(body.session_id):
        return {"ok": False, "message": "Missing or invalid session - call /api/session first."}
    target = body.target.strip()
    if not target:
        return {"ok": False, "message": "No target given."}
    try:
        _table("oposite_authorized_targets").upsert(
            {"session_id": body.session_id, "target": target},
            on_conflict="session_id,target",
        )
    except httpx.HTTPStatusError as e:
        return {"ok": False, "message": f"Couldn't save authorization: {e.response.text}"}
    return {"ok": True, "target": target}


@app.post("/api/parse")
def api_parse(body: RequestIn):
    """Preview only - parses the request and says what it WOULD do.
    Nothing runs, nothing is installed, no side effects at all."""
    intent = parse(body.text)

    if intent is None:
        return {
            "ok": False,
            "recognized": False,
            "message": "I didn't recognize that as something I can do yet. "
                       "Try phrasing it like \"check example.com for open ports\".",
        }

    if not registry.is_registered(intent.tool):
        return {
            "ok": False,
            "recognized": True,
            "message": f"\"{intent.description}\" is recognized, but isn't wired up to a tool yet.",
        }

    return {
        "ok": True,
        "recognized": True,
        "tool": intent.tool,
        "target": intent.target,
        "description": intent.description,
        "risk": intent.risk,
        "needs_authorization": intent.risk in ("active", "intrusive"),
    }


@app.post("/api/run")
def api_run(body: RunIn):
    """Actually runs the tool - only after the person has seen the
    preview from /api/parse and explicitly confirmed."""
    intent = parse(body.text)

    if intent is None or not registry.is_registered(intent.tool):
        return {"ok": False, "message": "Nothing to run - re-check with /api/parse first."}

    if intent.risk in ("active", "intrusive"):
        if not _is_authorized(body.session_id, intent.target):
            return {
                "ok": False,
                "needs_authorization": True,
                "message": f"This is an active check against {intent.target}. Confirm you own "
                           f"it or have explicit permission to test it first - "
                           f"call /api/authorize with this target, then try again.",
            }

    binary = registry.binary_for(intent.tool)
    if binary:
        try:
            installed = installer.offer_install(binary, confirm_callback=_auto_confirm_install)
        except Exception as e:
            return {"ok": False, "message": f"Install step failed: {e}"}
        if not installed:
            return {"ok": False, "message": f"'{binary}' isn't available on this server right now."}

    try:
        result = registry.run(intent.tool, intent.target)
    except Exception as e:
        return {"ok": False, "message": f"The tool crashed: {e}\n{traceback.format_exc(limit=2)}"}

    if _supabase_configured and _is_valid_session(body.session_id):
        try:
            _table("oposite_run_log").insert({
                "session_id": body.session_id,
                "tool": intent.tool,
                "target": intent.target,
                "raw_text": body.text,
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
