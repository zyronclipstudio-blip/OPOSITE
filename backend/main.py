"""OPOSITE website/API service.

Security tools are managed and launched by the user inside local Kali Linux.
This service provides website delivery, health checks and desktop licence
verification only. Legacy scanner endpoints return 410 so old clients cannot
invoke the retired scanner runner.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re

import httpx
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

_SUPABASE_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
_SUPABASE_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
_supabase_configured = bool(_SUPABASE_URL and _SUPABASE_KEY)
_LICENSE_KEY_RE = re.compile(r"[A-Za-z0-9_-]{1,256}")


class _SupabaseTable:
    """Small read-only PostgREST helper used for licence verification."""

    def __init__(self, table: str):
        self._url = f"{_SUPABASE_URL}/rest/v1/{table}"
        self._headers = {
            "apikey": _SUPABASE_KEY,
            "Authorization": f"Bearer {_SUPABASE_KEY}",
        }

    def select_match(self, select: str = "id", **filters) -> list[dict]:
        params = {"select": select, "limit": "1"}
        for key, value in filters.items():
            params[key] = f"eq.{value}"
        response = httpx.get(self._url, headers=self._headers, params=params, timeout=15)
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, list):
            raise RuntimeError("Supabase returned an invalid query response.")
        return payload


def _table(name: str) -> _SupabaseTable:
    return _SupabaseTable(name)


def _rate_limit_hit(key: str, limit: int, window_seconds: int) -> bool:
    """Atomically consume a rate-limit slot using a database upsert."""
    response = httpx.post(
        f"{_SUPABASE_URL}/rest/v1/rpc/oposite_rate_limit_hit",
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


def _client_ip(request: Request) -> str:
    """Resolve the visitor IP on Railway public ingress without trusting arbitrary hosts."""
    public_domain = os.environ.get("RAILWAY_PUBLIC_DOMAIN", "").strip().lower()
    request_host = (request.url.hostname or "").strip().lower()
    if public_domain and request_host == public_domain:
        candidate = request.headers.get("x-real-ip", "").strip()
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass
    return request.client.host if request.client else "unknown"


def _rate_limit_response(request: Request, action: str, limit: int, window_seconds: int):
    """Fail closed when shared rate-limit storage is unavailable."""
    if not _supabase_configured:
        return JSONResponse(
            status_code=503,
            content={"ok": False, "message": "Rate-limit storage is unavailable. Try again later."},
        )
    client_ip = _client_ip(request)
    digest = hashlib.sha256(f"{action}:{client_ip}".encode("utf-8")).hexdigest()
    key = f"oposite:{action}:{digest}"
    try:
        allowed = _rate_limit_hit(key, limit, window_seconds)
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"ok": False, "message": "Rate-limit storage could not be reached."},
        )
    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"ok": False, "message": "Too many requests. Please slow down and try again."},
        )
    return None


app = FastAPI(title="OPOSITE website service")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],
    allow_methods=["*"],
    allow_headers=["*"],
)



@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Apply baseline browser protections and prevent API response caching."""
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("Content-Security-Policy",
        "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; upgrade-insecure-requests",
    )
    response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


class LicenseVerifyIn(BaseModel):
    license_key: str = Field(min_length=1, max_length=256)


@app.get("/api/health")
def health():
    """Public liveness check; do not disclose backend secret configuration."""
    return {
        "ok": True,
        "scanner_execution": "local_kali_only",
    }


@app.post("/api/license/verify")
def api_license_verify(body: LicenseVerifyIn, request: Request):
    """Verify a desktop Pro licence without exposing its key in a URL."""
    license_key = body.license_key.strip()
    # Licence keys are URL-safe random values. Reject filter syntax and
    # control characters before constructing a PostgREST filter.
    if not _LICENSE_KEY_RE.fullmatch(license_key):
        return {"valid": False, "reason": "That license key isn't valid."}

    limited = _rate_limit_response(request, "license_verify", limit=10, window_seconds=60)
    if limited is not None:
        return JSONResponse(
            status_code=limited.status_code,
            content={
                "valid": False,
                "reason": (
                    "License verification is temporarily unavailable."
                    if limited.status_code >= 500
                    else "Too many verification attempts. Try again shortly."
                ),
            },
        )

    try:
        rows = _table("oposite_licenses").select_match(
            select="tier,active",
            license_key=license_key,
            active="true",
        )
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"valid": False, "reason": "License verification is temporarily unavailable."},
        )

    if not rows or rows[0].get("active") is not True:
        return {"valid": False, "reason": "That license key isn't recognized or is inactive."}
    tier = rows[0].get("tier")
    if tier != "pro":
        return {"valid": False, "reason": "That license key isn't valid for a paid tier."}
    return {"valid": True, "tier": tier}



def _retired_scanner_endpoint():
    return JSONResponse(
        status_code=410,
        content={
            "ok": False,
            "local_only": True,
            "message": (
                "OPOSITE no longer parses or executes security scans on a server. "
                "Discover and install tools in the Windows app, then run them yourself inside Kali Linux."
            ),
        },
    )


@app.get("/api/catalog")
def api_catalog():
    """The current catalogue comes from the user's local Kali APT metadata."""
    return _retired_scanner_endpoint()


@app.post("/api/parse")
def api_parse():
    return _retired_scanner_endpoint()


@app.post("/api/run")
def api_run():
    return _retired_scanner_endpoint()


@app.post("/api/session")
def api_session():
    return _retired_scanner_endpoint()


@app.post("/api/authorize")
def api_authorize():
    return _retired_scanner_endpoint()


@app.post("/api/verify")
def api_verify():
    return _retired_scanner_endpoint()


_SITE_EXPORT_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "site-out")
if os.path.isdir(_SITE_EXPORT_DIR):
    app.mount("/", StaticFiles(directory=_SITE_EXPORT_DIR, html=True), name="site")
