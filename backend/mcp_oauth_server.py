"""OPOSITE-owned account and OAuth 2.1 authorization server.

This is deliberately separate from the MCP resource server. It implements
email/password identity, verified-email gating, Google OIDC sign-in,
authorization-code + PKCE, refresh rotation, client registration and revocation.
"""
from __future__ import annotations

import base64
import hashlib
import html
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

import httpx
import jwt
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from backend.mcp_auth import (
    hash_password, verify_password, new_opaque_token, token_digest,
    verify_pkce_s256, normalize_email,
)

router = APIRouter()
DB_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
DB_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
PUBLIC_ORIGIN = os.environ.get("OPOSITE_PUBLIC_ORIGIN", "https://oposite-production-390b0051.up.railway.app").rstrip("/")
MCP_RESOURCE = os.environ.get("OPOSITE_MCP_RESOURCE_URL", PUBLIC_ORIGIN + "/mcp/")
COOKIE_NAME = "oposite_auth"
SESSION_TTL = 60 * 60 * 24 * 14
ACCESS_TTL = 60 * 15
REFRESH_TTL = 60 * 60 * 24 * 30
ALLOWED_SCOPES = {"oposite:tools:read", "oposite:actions:request", "oposite:actions:execute"}
EMAIL_FROM = os.environ.get("OPOSITE_EMAIL_FROM", "")
RESEND_KEY = os.environ.get("RESEND_API_KEY", "")
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
GOOGLE_REDIRECT_URI = os.environ.get("OPOSITE_GOOGLE_REDIRECT_URI", PUBLIC_ORIGIN + "/auth/google/callback")
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"


class StoreError(RuntimeError):
    pass


def _headers(prefer: str | None = None) -> dict:
    if not DB_URL or not DB_KEY:
        raise StoreError("Account storage is not configured.")
    value = {"apikey": DB_KEY, "Authorization": f"Bearer {DB_KEY}", "Content-Type": "application/json"}
    if prefer:
        value["Prefer"] = prefer
    return value


def _url(table: str) -> str:
    return f"{DB_URL}/rest/v1/{table}"


def _select(table: str, select: str = "*", *raw_filters: str, **filters) -> list[dict]:
    params = {"select": select, "limit": "100"}
    for item in raw_filters:
        if "=" not in item:
            raise ValueError("Invalid database filter.")
        key, value = item.split("=", 1)
        params[key] = value
    params.update(filters)
    response = httpx.get(_url(table), headers=_headers(), params=params, timeout=10)
    response.raise_for_status()
    rows = response.json()
    if not isinstance(rows, list):
        raise StoreError("Unexpected account database response.")
    return rows


def _insert(table: str, row: dict) -> list[dict]:
    response = httpx.post(_url(table), headers=_headers("return=representation"), json=row, timeout=10)
    response.raise_for_status()
    rows = response.json()
    if not isinstance(rows, list):
        raise StoreError("Unexpected account database response.")
    return rows


def _patch(table: str, filters: dict, values: dict) -> list[dict]:
    response = httpx.patch(_url(table), headers=_headers("return=representation"), params=filters, json=values, timeout=10)
    response.raise_for_status()
    rows = response.json()
    if not isinstance(rows, list):
        raise StoreError("Unexpected account database response.")
    return rows


def _event(event_type: str, user_id: str | None = None, client_id: str | None = None, details: dict | None = None) -> None:
    try:
        _insert("oposite_auth_events", {
            "event_type": event_type, "user_id": user_id, "client_id": client_id,
            "details": details or {},
        })
    except Exception:
        # Audit persistence should be monitored; never leak secrets or fail open on auth.
        pass




def _auth_rate_limit(request: Request, action: str, limit: int, window_seconds: int = 900):
    """Use the same atomic database rate limiter as the main API; fail closed."""
    if not DB_URL or not DB_KEY:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Authentication rate limiting is unavailable."})
    ip = request.client.host if request.client else "unknown"
    key = "oposite:identity:" + hashlib.sha256(f"{action}:{ip}".encode()).hexdigest()
    try:
        response = httpx.post(
            f"{DB_URL}/rest/v1/rpc/rate_limit_hit",
            headers={"apikey": DB_KEY, "Authorization": f"Bearer {DB_KEY}", "Content-Type": "application/json"},
            json={"p_key": key, "p_max": limit, "p_window_seconds": window_seconds},
            timeout=8,
        )
        response.raise_for_status()
        if response.json() is not True:
            return JSONResponse(status_code=429, content={"ok": False, "message": "Too many attempts. Try again later."})
        return None
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Authentication rate limiting is unavailable."})


def _require_csrf(request: Request, form_token: str = "") -> bool:
    cookie = request.cookies.get("oposite_csrf", "")
    return bool(cookie and form_token and secrets.compare_digest(cookie, form_token) and len(cookie) <= 256)


def _google_state_matches(request_state: str, cookie_state: str) -> bool:
    return bool(
        isinstance(request_state, str) and isinstance(cookie_state, str)
        and request_state and cookie_state and len(request_state) <= 256
        and secrets.compare_digest(request_state, cookie_state)
    )


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat()


def _safe_json_error(status: int, error: str, description: str):
    return JSONResponse(status_code=status, content={"error": error, "error_description": description})


def _html_page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title)} · OPOSITE</title>"
        "<style>body{font:16px system-ui;background:#090909;color:#f4f0e5;display:grid;"
        "min-height:100vh;place-items:center;margin:0}.card{width:min(440px,calc(100% - 40px));"
        "background:#151515;border:1px solid #806a35;border-radius:18px;padding:28px;box-sizing:border-box}"
        "h1{font-size:24px}p{color:#c5c0b5;line-height:1.5}label{display:block;margin:14px 0 6px}"
        "input{box-sizing:border-box;width:100%;padding:12px;background:#080808;color:white;"
        "border:1px solid #51472f;border-radius:8px}button{margin-top:18px;width:100%;padding:13px;"
        "background:#c5a45a;color:#111;border:0;border-radius:8px;font-weight:700;cursor:pointer}"
        "a{color:#d9bd78}.muted{font-size:13px;color:#999}</style>"
        f"<main class='card'><h1>{html.escape(title)}</h1>{body}</main></html>",
        headers={"Referrer-Policy": "no-referrer", "Cache-Control": "no-store"},
    )


def _parse_form(request_body: bytes) -> dict[str, str]:
    parsed = parse_qs(request_body.decode("utf-8", "strict"), keep_blank_values=True, max_num_fields=40)
    return {key: values[0] for key, values in parsed.items() if values}


def _client(client_id: str) -> dict | None:
    if not isinstance(client_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", client_id):
        return None
    rows = _select("oposite_oauth_clients", "client_id,client_name,redirect_uris,grant_types,response_types,token_endpoint_auth_method,disabled_at", f"client_id=eq.{client_id}")
    return rows[0] if len(rows) == 1 and not rows[0].get("disabled_at") else None


def _session(request: Request) -> tuple[dict | None, str | None]:
    raw = request.cookies.get(COOKIE_NAME, "")
    if not raw or len(raw) > 256:
        return None, None
    digest = token_digest(raw)
    rows = _select(
        "oposite_auth_sessions", "session_hash,user_id,csrf_hash,expires_at,revoked_at",
        f"session_hash=eq.{digest}", "revoked_at=is.null",
    )
    if len(rows) != 1:
        return None, None
    row = rows[0]
    try:
        expiry = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
        if expiry <= _now():
            return None, None
    except (KeyError, TypeError, ValueError):
        return None, None
    users = _select("oposite_users", "user_id,email,display_name,email_verified_at,disabled_at", f"user_id=eq.{row['user_id']}")
    if len(users) != 1 or users[0].get("disabled_at"):
        return None, None
    csrf = request.cookies.get("oposite_csrf", "")
    return users[0], csrf


def _session_csrf_valid(request: Request, user_id: str, form_token: str) -> bool:
    raw = request.cookies.get(COOKIE_NAME, "")
    if not raw or not _require_csrf(request, form_token):
        return False
    rows = _select(
        "oposite_auth_sessions", "csrf_hash",
        f"session_hash=eq.{token_digest(raw)}",
        f"user_id=eq.{user_id}",
        "revoked_at=is.null",
    )
    return len(rows) == 1 and secrets.compare_digest(
        rows[0].get("csrf_hash", ""), token_digest(form_token)
    )


def _new_session(user_id: str) -> tuple[str, str]:
    cookie, _ = new_opaque_token()
    csrf, _ = new_opaque_token()
    _insert("oposite_auth_sessions", {
        "session_hash": token_digest(cookie), "user_id": user_id,
        "csrf_hash": token_digest(csrf), "expires_at": _iso(_now() + timedelta(seconds=SESSION_TTL)),
    })
    return cookie, csrf


def _cookie(response, value: str):
    response.set_cookie(
        COOKIE_NAME, value, max_age=SESSION_TTL, httponly=True, secure=True,
        samesite="lax", path="/",
    )
    return response


def _send_verification(email: str, token: str) -> None:
    if not RESEND_KEY or not EMAIL_FROM:
        raise StoreError("Email verification delivery is not configured on this server.")
    link = PUBLIC_ORIGIN + "/auth/verify-email?" + urlencode({"token": token})
    response = httpx.post(
        "https://api.resend.com/emails",
        headers={"Authorization": f"Bearer {RESEND_KEY}", "Content-Type": "application/json"},
        json={
            "from": EMAIL_FROM, "to": [email], "subject": "Verify your OPOSITE account",
            "html": f"<p>Verify your OPOSITE email address:</p><p><a href='{html.escape(link, quote=True)}'>Verify email</a></p><p>This link expires in 30 minutes. If you did not create this account, ignore this message.</p>",
        }, timeout=10,
    )
    response.raise_for_status()


@router.get("/auth/providers")
def auth_providers():
    return {"email_password": True, "google": bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)}


@router.get("/auth/google/start")
def google_start(request: Request):
    limited = _auth_rate_limit(request, "google-start", 10, 900)
    if limited:
        return limited
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Google sign-in is not configured yet."})
    try:
        parsed = urlsplit(GOOGLE_REDIRECT_URI)
        if parsed.scheme != "https" or parsed.netloc != urlsplit(PUBLIC_ORIGIN).netloc or parsed.path != "/auth/google/callback":
            return JSONResponse(status_code=503, content={"ok": False, "message": "Google sign-in redirect configuration is invalid."})
        state, _ = new_opaque_token()
        nonce, _ = new_opaque_token()
        _insert("oposite_google_auth_states", {
            "state_hash": token_digest(state), "nonce_hash": token_digest(nonce),
            "expires_at": _iso(_now() + timedelta(minutes=10)),
        })
        query = urlencode({
            "client_id": GOOGLE_CLIENT_ID,
            "redirect_uri": GOOGLE_REDIRECT_URI,
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "prompt": "select_account",
        })
        response = RedirectResponse("https://accounts.google.com/o/oauth2/v2/auth?" + query, status_code=302)
        response.set_cookie(
            "oposite_google_state", state, max_age=600, httponly=True,
            secure=True, samesite="lax", path="/",
        )
        return response
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Google sign-in could not be started."})


@router.get("/auth/google/callback")
def google_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    state_cookie = request.cookies.get("oposite_google_state", "")
    if (
        error or not code or not state or len(code) > 4096 or len(state) > 256
        or not _google_state_matches(state, state_cookie)
    ):
        return _html_page("Google sign-in cancelled", "<p>Google sign-in was cancelled or the callback was invalid.</p><p><a href='/integrations/'>Return to OPOSITE</a></p>")
    try:
        state_hash = token_digest(state)
        rows = _select("oposite_google_auth_states", "state_hash,nonce_hash,expires_at,consumed_at", f"state_hash=eq.{state_hash}", "consumed_at=is.null")
        if len(rows) != 1:
            return _html_page("Sign-in expired", "<p>This Google sign-in request is invalid or already used.</p><p><a href='/integrations/'>Restart sign-in</a></p>")
        state_row = rows[0]
        if datetime.fromisoformat(state_row["expires_at"].replace("Z", "+00:00")) <= _now():
            return _html_page("Sign-in expired", "<p>Restart Google sign-in from OPOSITE.</p>")
        consumed = _patch("oposite_google_auth_states", {"state_hash": f"eq.{state_hash}", "consumed_at": "is.null"}, {"consumed_at": _iso(_now())})
        if len(consumed) != 1:
            return _html_page("Sign-in expired", "<p>This Google sign-in request was already used.</p>")
        token_response = httpx.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "redirect_uri": GOOGLE_REDIRECT_URI,
                "grant_type": "authorization_code",
            },
            headers={"Accept": "application/json"},
            timeout=10,
        )
        token_response.raise_for_status()
        token_data = token_response.json()
        id_token = token_data.get("id_token") if isinstance(token_data, dict) else None
        if not isinstance(id_token, str) or not id_token:
            raise ValueError("Google did not return an ID token.")
        signing_key = jwt.PyJWKClient(GOOGLE_JWKS_URL, timeout=5).get_signing_key_from_jwt(id_token)
        claims = jwt.decode(
            id_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=GOOGLE_CLIENT_ID,
            issuer=["https://accounts.google.com", "accounts.google.com"],
            options={"require": ["exp", "iat", "sub", "iss", "aud", "nonce"]},
        )
        nonce = claims.get("nonce", "")
        if not isinstance(nonce, str) or not secrets.compare_digest(token_digest(nonce), state_row["nonce_hash"]):
            raise ValueError("Google OIDC nonce validation failed.")
        if claims.get("email_verified") is not True:
            raise ValueError("Google email is not verified.")
        email = normalize_email(claims.get("email", ""))
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject or len(subject) > 255:
            raise ValueError("Google subject is invalid.")
        identities = _select("oposite_user_identities", "user_id", "provider=eq.google", f"provider_subject=eq.{subject}")
        if identities:
            users = _select("oposite_users", "user_id,email,disabled_at", f"user_id=eq.{identities[0]['user_id']}")
            if len(users) != 1 or users[0].get("disabled_at"):
                return _html_page("Account unavailable", "<p>This OPOSITE account is unavailable.</p>")
            user_id = users[0]["user_id"]
        else:
            existing = _select("oposite_users", "user_id", f"email_normalized=eq.{email}")
            if existing:
                return _html_page("Account already exists", "<p>An OPOSITE account already uses this email. Sign in with that account first. OPOSITE will not automatically link accounts based only on matching email addresses.</p><p><a href='/integrations/'>Return to sign in</a></p>")
            display_name = str(claims.get("name", "")).strip()[:80] or None
            created = _insert("oposite_users", {
                "email": email, "display_name": display_name,
                "email_verified_at": _iso(_now()),
            })
            if len(created) != 1:
                raise StoreError("Google account could not be created.")
            user_id = created[0]["user_id"]
            _insert("oposite_user_identities", {
                "user_id": user_id, "provider": "google",
                "provider_subject": subject, "provider_email": email,
            })
        cookie, csrf = _new_session(user_id)
        _event("google_login", user_id)
        response = RedirectResponse("/integrations/", status_code=303)
        response.delete_cookie("oposite_google_state", path="/", secure=True, httponly=True, samesite="lax")
        _cookie(response, cookie)
        response.set_cookie("oposite_csrf", csrf, max_age=SESSION_TTL, httponly=False, secure=True, samesite="lax", path="/")
        return response
    except Exception:
        return _html_page("Google sign-in failed", "<p>OPOSITE could not verify this Google sign-in. No session was created. Try again.</p><p><a href='/integrations/'>Return to OPOSITE</a></p>")


@router.post("/auth/register")
async def register(request: Request):
    limited = _auth_rate_limit(request, "register", 5, 3600)
    if limited:
        return limited
    try:
        body = await request.json()
        email = normalize_email(body.get("email", ""))
        password = body.get("password", "")
        display_name = str(body.get("display_name", "")).strip()[:80] or None
        password_hash = hash_password(password)
        if not RESEND_KEY or not EMAIL_FROM:
            return JSONResponse(status_code=503, content={"ok": False, "message": "Email verification delivery is not configured. Registration is unavailable."})
        if _select("oposite_users", "user_id", f"email_normalized=eq.{email}"):
            return JSONResponse(status_code=202, content={
                "ok": True,
                "message": "If this address can be registered, check your email for next steps.",
            })
        created = _insert("oposite_users", {"email": email, "display_name": display_name, "password_hash": password_hash})
        if len(created) != 1:
            raise StoreError("Account could not be created.")
        user_id = created[0]["user_id"]
        token, _ = new_opaque_token()
        _insert("oposite_email_verifications", {
            "token_hash": token_digest(token), "user_id": user_id,
            "expires_at": _iso(_now() + timedelta(minutes=30)),
        })
        _send_verification(email, token)
        _event("account_registered", user_id)
        return JSONResponse(status_code=202, content={"ok": True, "message": "If this address can be registered, check your email for next steps."})
    except (ValueError, TypeError):
        return _safe_json_error(400, "invalid_request", "Enter a valid email address and a password of at least 12 characters.")
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Registration is temporarily unavailable. No login session was created."})


@router.post("/auth/resend-verification")
async def resend_verification(request: Request):
    limited = _auth_rate_limit(request, "resend-verification", 5, 3600)
    if limited:
        return limited
    try:
        body = await request.json()
        email = normalize_email(body.get("email", ""))
        rows = _select("oposite_users", "user_id,email_verified_at,disabled_at", f"email_normalized=eq.{email}")
        # Avoid disclosing whether an account exists or is already verified.
        if len(rows) == 1 and not rows[0].get("email_verified_at") and not rows[0].get("disabled_at"):
            token, _ = new_opaque_token()
            _insert("oposite_email_verifications", {
                "token_hash": token_digest(token), "user_id": rows[0]["user_id"],
                "expires_at": _iso(_now() + timedelta(minutes=30)),
            })
            _send_verification(email, token)
        return JSONResponse(status_code=202, content={"ok": True, "message": "If the account needs verification, an email will be sent."})
    except (ValueError, TypeError):
        return _safe_json_error(400, "invalid_request", "Enter a valid email address.")
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Verification email service is temporarily unavailable."})


def _valid_email_verification(token: str):
    if not token or len(token) > 256:
        return None
    digest = token_digest(token)
    rows = _select("oposite_email_verifications", "token_hash,user_id,expires_at,consumed_at", f"token_hash=eq.{digest}", "consumed_at=is.null")
    if len(rows) != 1:
        return None
    row = rows[0]
    try:
        if datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00")) <= _now():
            return None
    except (KeyError, ValueError, TypeError):
        return None
    return digest, row


@router.get("/auth/verify-email")
def verify_email(token: str):
    # Email security scanners often prefetch GET links. Never consume a token here.
    if _valid_email_verification(token) is None:
        return _html_page("Link expired", "<p>This verification link is invalid or has already been used.</p>")
    safe_token = html.escape(token, quote=True)
    body = (
        "<p>Confirm that you want to verify this email address.</p>"
        "<form method='post' action='/auth/verify-email/confirm'>"
        f"<input type='hidden' name='token' value='{safe_token}'>"
        "<button type='submit'>Verify email</button></form>"
        "<p class='muted'>Opening this page does not verify your account.</p>"
    )
    return _html_page("Confirm your email", body)


@router.post("/auth/verify-email/confirm")
async def verify_email_confirm(request: Request):
    try:
        form = _parse_form(await request.body())
        token = form.get("token", "")
        verified = _valid_email_verification(token)
        if verified is None:
            return _html_page("Link expired", "<p>This verification link is invalid or has already been used.</p>")
        digest, row = verified
        changed = _patch(
            "oposite_email_verifications",
            {"token_hash": f"eq.{digest}", "consumed_at": "is.null"},
            {"consumed_at": _iso(_now())},
        )
        if len(changed) != 1:
            return _html_page("Link expired", "<p>This verification link was already used.</p>")
        _patch(
            "oposite_users",
            {"user_id": f"eq.{row['user_id']}", "email_verified_at": "is.null"},
            {"email_verified_at": _iso(_now())},
        )
        _event("email_verified", row["user_id"])
        return _html_page("Email verified", "<p>Your OPOSITE account is verified. You can now connect an AI client.</p><p><a href='/'>Return to OPOSITE</a></p>")
    except Exception:
        return _html_page("Verification unavailable", "<p>We could not verify this link right now. Please try again.</p>")


@router.post("/auth/login")
async def login(request: Request):
    limited = _auth_rate_limit(request, "login", 10, 900)
    if limited:
        return limited
    try:
        body = await request.json()
        email = normalize_email(body.get("email", ""))
        password = body.get("password", "")
        rows = _select("oposite_users", "user_id,email,password_hash,email_verified_at,disabled_at", f"email_normalized=eq.{email}")
        if len(rows) != 1 or rows[0].get("disabled_at") or not verify_password(password, rows[0].get("password_hash") or ""):
            return _safe_json_error(401, "invalid_credentials", "Email or password is incorrect.")
        user = rows[0]
        if not user.get("email_verified_at"):
            return _safe_json_error(403, "email_not_verified", "Verify your email before connecting an AI client.")
        cookie, _csrf = _new_session(user["user_id"])
        _event("account_login", user["user_id"])
        response = JSONResponse({"ok": True, "user": {"id": user["user_id"], "email": user["email"]}})
        _cookie(response, cookie)
        response.set_cookie("oposite_csrf", _csrf, max_age=SESSION_TTL, httponly=False, secure=True, samesite="lax", path="/")
        return response
    except (ValueError, TypeError):
        return _safe_json_error(400, "invalid_request", "Enter a valid email and password.")
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Login is temporarily unavailable."})


@router.post("/auth/logout")
def logout(request: Request):
    raw = request.cookies.get(COOKIE_NAME, "")
    if raw:
        try:
            user, _csrf = _session(request)
            if user and not _session_csrf_valid(request, user["user_id"], request.headers.get("x-oposite-csrf", "")):
                return JSONResponse(status_code=403, content={"ok": False, "message": "CSRF validation failed."})
            _patch("oposite_auth_sessions", {"session_hash": f"eq.{token_digest(raw)}", "revoked_at": "is.null"}, {"revoked_at": _iso(_now())})
        except Exception:
            return JSONResponse(status_code=503, content={"ok": False, "message": "Could not safely end this session."})
    response = JSONResponse({"ok": True})
    response.delete_cookie(COOKIE_NAME, path="/", secure=True, httponly=True, samesite="lax")
    response.delete_cookie("oposite_csrf", path="/", secure=True, httponly=False, samesite="lax")
    return response


@router.get("/auth/me")
def auth_me(request: Request):
    user, _csrf = _session(request)
    if not user:
        return JSONResponse(status_code=401, content={"ok": False, "message": "Sign in required."})
    return {"ok": True, "user": {"id": user["user_id"], "email": user["email"], "display_name": user.get("display_name")}}


@router.get("/auth/connections")
def auth_connections(request: Request):
    user, _csrf = _session(request)
    if not user:
        return JSONResponse(status_code=401, content={"ok": False, "message": "Sign in required."})
    grants = _select("oposite_oauth_grants", "grant_id,client_id,scopes,granted_at,revoked_at", f"user_id=eq.{user['user_id']}", "revoked_at=is.null")
    result = []
    for grant in grants:
        clients = _select("oposite_oauth_clients", "client_name", f"client_id=eq.{grant['client_id']}")
        result.append({
            "client_id": grant["client_id"],
            "client_name": clients[0]["client_name"] if clients else "Unknown client",
            "scopes": grant["scopes"],
            "connected_at": grant["granted_at"],
        })
    return {"ok": True, "connections": result}


@router.delete("/auth/connections/{client_id}")
async def disconnect_client(client_id: str, request: Request):
    user, _csrf = _session(request)
    if not user:
        return JSONResponse(status_code=401, content={"ok": False, "message": "Sign in required."})
    if not _session_csrf_valid(request, user["user_id"], request.headers.get("x-oposite-csrf", "")):
        return JSONResponse(status_code=403, content={"ok": False, "message": "CSRF validation failed."})
    grants = _select("oposite_oauth_grants", "grant_id", f"user_id=eq.{user['user_id']}", f"client_id=eq.{client_id}", "revoked_at=is.null")
    if not grants:
        return JSONResponse(status_code=404, content={"ok": False, "message": "Connection not found."})
    grant_id = grants[0]["grant_id"]
    _patch("oposite_oauth_grants", {"grant_id": f"eq.{grant_id}", "revoked_at": "is.null"}, {"revoked_at": _iso(_now())})
    _patch("oposite_oauth_tokens", {"grant_id": f"eq.{grant_id}", "revoked_at": "is.null"}, {"revoked_at": _iso(_now())})
    _event("oauth_client_disconnected", user["user_id"], client_id)
    return {"ok": True}


@router.get("/auth/approvals")
def auth_approvals(request: Request):
    """List only the signed-in user's pending and recently decided MCP requests."""
    limited = _auth_rate_limit(request, "approval-list", 60, 60)
    if limited:
        return limited
    user, _csrf = _session(request)
    if not user:
        return JSONResponse(status_code=401, content={"ok": False, "message": "Sign in required."})
    now = _now()
    try:
        rows = _select(
            "oposite_mcp_action_approvals",
            "approval_id,client_id,request_text,tool,target,risk,status,created_at,expires_at,decided_at,decision_note,execution_started_at,execution_finished_at,execution_ok,execution_error",
            f"user_id=eq.{user['user_id']}",
            "order=created_at.desc",
            "limit=25",
        )
        result = []
        for row in rows:
            # A GET request must not mutate approval state. Expiry is derived for display.
            if row.get("status") == "pending":
                try:
                    expiry = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
                    if expiry <= now:
                        row = {**row, "status": "expired"}
                except (KeyError, TypeError, ValueError):
                    row = {**row, "status": "expired"}
            clients = _select("oposite_oauth_clients", "client_name", f"client_id=eq.{row['client_id']}")
            result.append({
                **row,
                "client_name": clients[0]["client_name"] if clients else "Unknown client",
            })
        return {"ok": True, "approvals": result}
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Approval requests are temporarily unavailable."})


@router.post("/auth/approvals/{approval_id}/decision")
async def decide_approval(approval_id: str, request: Request):
    """Approve one parsed action and bind it to a fresh guarded workspace session."""
    limited = _auth_rate_limit(request, "approval-decision", 30, 900)
    if limited:
        return limited
    user, _csrf = _session(request)
    if not user:
        return JSONResponse(status_code=401, content={"ok": False, "message": "Sign in required."})
    csrf_token = request.headers.get("x-oposite-csrf", "")
    raw_session = request.cookies.get(COOKIE_NAME, "")
    try:
        session_rows = _select(
            "oposite_auth_sessions", "session_hash,csrf_hash",
            f"session_hash=eq.{token_digest(raw_session)}",
            f"user_id=eq.{user['user_id']}",
            "revoked_at=is.null",
        ) if raw_session else []
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Could not validate the approval session."})
    if (
        len(session_rows) != 1
        or not _require_csrf(request, csrf_token)
        or not secrets.compare_digest(session_rows[0].get("csrf_hash", ""), token_digest(csrf_token))
    ):
        return JSONResponse(status_code=403, content={"ok": False, "message": "CSRF validation failed."})
    try:
        approval_id = str(uuid.UUID(approval_id))
        body = await request.json()
        decision = body.get("decision") if isinstance(body, dict) else None
        if decision not in {"approve", "deny"}:
            return JSONResponse(status_code=400, content={"ok": False, "message": "Choose approve or deny."})

        now = _now()
        approvals = _select(
            "oposite_mcp_action_approvals",
            "approval_id,user_id,client_id,request_text,tool,target,risk,status,expires_at",
            f"approval_id=eq.{approval_id}",
            f"user_id=eq.{user['user_id']}",
            "status=eq.pending",
            f"expires_at=gt.{_iso(now)}",
        )
        if len(approvals) != 1:
            return JSONResponse(status_code=409, content={"ok": False, "message": "This request is no longer pending, has expired, or does not belong to this account."})
        action = approvals[0]

        update_values = {
            "status": "denied" if decision == "deny" else "approved",
            "decided_at": _iso(now),
            "decision_user_id": user["user_id"],
            "decision_note": "Denied in OPOSITE dashboard." if decision == "deny" else
                "Approved by the account owner. Execution remains single-use and requires the connected MCP client to hold the execution scope.",
        }

        if decision == "approve":
            authorization_type = None
            reference = ""
            if action.get("risk") in {"active", "intrusive"}:
                if body.get("authorization_confirmed") is not True:
                    return JSONResponse(status_code=400, content={
                        "ok": False,
                        "message": "Confirm that you own this target or have explicit permission to test it before approving this active action.",
                    })
                authorization_type = str(body.get("authorization_type", "")).strip().lower()
                if authorization_type not in {"asset", "bug_bounty", "client", "lab"}:
                    return JSONResponse(status_code=400, content={"ok": False, "message": "Choose your authorization basis: own asset, bug bounty, authorized client, or local lab."})
                reference = body.get("authorization_reference", "")
                if not isinstance(reference, str) or len(reference) > 2048:
                    return JSONResponse(status_code=400, content={"ok": False, "message": "Authorization reference is invalid."})
                reference = reference.strip()
                if authorization_type == "bug_bounty":
                    parsed_reference = urlsplit(reference)
                    if parsed_reference.scheme != "https" or not parsed_reference.hostname or parsed_reference.username or parsed_reference.password:
                        return JSONResponse(status_code=400, content={"ok": False, "message": "Enter the HTTPS URL of the bug-bounty programme or its scope page."})

            # Every approved request gets its own server-created workspace session.
            # The MCP client cannot choose or supply this session identifier.
            workspace_sessions = _insert("oposite_web_sessions", {})
            if len(workspace_sessions) != 1:
                raise StoreError("Could not create the guarded workspace session.")
            execution_session_id = workspace_sessions[0].get("session_id")
            try:
                execution_session_id = str(uuid.UUID(execution_session_id))
            except (ValueError, TypeError, AttributeError):
                raise StoreError("The guarded workspace returned an invalid session.")

            if authorization_type:
                # This is an explicit, account-owner attestation tied to this
                # approval's target and fresh server-created session.
                _insert("oposite_authorized_targets", {
                    "session_id": execution_session_id,
                    "target": action["target"],
                    "verification_token": None,
                    "verify_method": "permission_attestation",
                    "authorization_type": authorization_type,
                    "authorization_reference": reference or None,
                    "authorization_attested_at": _iso(now),
                    "created_at": _iso(now),
                    "verified": True,
                    "verified_at": _iso(now),
                })
                update_values["decision_note"] = (
                    "Approved by account owner with target authorization attestation. "
                    "Execution remains single-use and requires the connected MCP client to hold the execution scope."
                )

            update_values["execution_session_id"] = execution_session_id

        rows = _patch(
            "oposite_mcp_action_approvals",
            {
                "approval_id": f"eq.{approval_id}",
                "user_id": f"eq.{user['user_id']}",
                "status": "eq.pending",
                "expires_at": f"gt.{_iso(now)}",
            },
            update_values,
        )
        if len(rows) != 1:
            return JSONResponse(status_code=409, content={"ok": False, "message": "This request was already decided, has expired, or is no longer pending."})
        _event(
            "mcp_action_approval_" + decision,
            user["user_id"],
            rows[0].get("client_id"),
            {"approval_id": approval_id, "tool": rows[0].get("tool"), "risk": rows[0].get("risk")},
        )
        return {
            "ok": True,
            "approval": rows[0],
            "execution_ready": decision == "approve",
            "will_execute": False,
        }
    except ValueError:
        return JSONResponse(status_code=400, content={"ok": False, "message": "Invalid approval request ID."})
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Could not safely record the approval decision. No tool was run."})


@router.get("/.well-known/oauth-authorization-server")
def authorization_server_metadata():
    base = PUBLIC_ORIGIN
    return {
        "issuer": base,
        "authorization_endpoint": base + "/oauth/authorize",
        "token_endpoint": base + "/oauth/token",
        "registration_endpoint": base + "/oauth/register",
        "revocation_endpoint": base + "/oauth/revoke",
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": sorted(ALLOWED_SCOPES),
        "client_id_metadata_document_supported": False,
    }


@router.get("/.well-known/oauth-protected-resource/mcp")
def protected_resource_metadata():
    return {
        "resource": MCP_RESOURCE,
        "authorization_servers": [PUBLIC_ORIGIN],
        "scopes_supported": sorted(ALLOWED_SCOPES),
        "bearer_methods_supported": ["header"],
    }


@router.post("/oauth/register")
async def register_client(request: Request):
    limited = _auth_rate_limit(request, "client-register", 20, 3600)
    if limited:
        return limited
    try:
        body = await request.json()
        name = str(body.get("client_name", "")).strip()[:120]
        redirects = body.get("redirect_uris")
        if not name or not isinstance(redirects, list) or not 1 <= len(redirects) <= 10:
            return _safe_json_error(400, "invalid_client_metadata", "client_name and redirect_uris are required.")
        clean = []
        for uri in redirects:
            if not isinstance(uri, str) or len(uri) > 2048:
                return _safe_json_error(400, "invalid_redirect_uri", "Each redirect URI must be a valid string.")
            try:
                parsed = urlsplit(uri)
                hostname = parsed.hostname
                port = parsed.port  # Accessing this also rejects malformed and out-of-range ports.
            except ValueError:
                return _safe_json_error(400, "invalid_redirect_uri", "Redirect URI must be an absolute URL with a valid host and port.")
            if not parsed.netloc or not hostname or parsed.netloc.endswith(":"):
                return _safe_json_error(400, "invalid_redirect_uri", "Redirect URI must include a valid host.")
            local = hostname in {"localhost", "127.0.0.1", "::1"}
            if parsed.scheme != "https" and not (local and parsed.scheme == "http"):
                return _safe_json_error(400, "invalid_redirect_uri", "Redirect URIs must use HTTPS, except localhost development callbacks.")
            if parsed.username or parsed.password or parsed.fragment:
                return _safe_json_error(400, "invalid_redirect_uri", "Redirect URI userinfo and fragments are not allowed.")
            if uri in clean:
                return _safe_json_error(400, "invalid_redirect_uri", "Duplicate redirect URI.")
            clean.append(uri)
        client_id = secrets.token_urlsafe(24)
        _insert("oposite_oauth_clients", {
            "client_id": client_id, "client_name": name, "redirect_uris": clean,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], "token_endpoint_auth_method": "none",
        })
        return JSONResponse(status_code=201, content={
            "client_id": client_id, "client_name": name, "redirect_uris": clean,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], "token_endpoint_auth_method": "none",
        })
    except Exception:
        return JSONResponse(status_code=503, content={"error": "server_error", "error_description": "Client registration is temporarily unavailable."})


def _authorize_params(query: dict[str, str]) -> tuple[dict | None, str | None]:
    required = ("response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state")
    if (
        any(not query.get(k) for k in required)
        or query.get("response_type") != "code"
        or query.get("code_challenge_method") != "S256"
        or len(query.get("state", "")) > 256
    ):
        return None, "invalid_request"
    client = _client(query["client_id"])
    if not client or query["redirect_uri"] not in (client.get("redirect_uris") or []):
        return None, "invalid_client"
    scopes = query.get("scope", "").split()
    if not scopes or not set(scopes).issubset(ALLOWED_SCOPES):
        return None, "invalid_scope"
    if len(query["code_challenge"]) != 43:
        return None, "invalid_request"
    if query.get("resource") != MCP_RESOURCE:
        return None, "invalid_target"
    return {"client": client, "client_id": query["client_id"], "redirect_uri": query["redirect_uri"],
            "challenge": query["code_challenge"], "scope": scopes, "state": query.get("state", "")}, None


@router.get("/oauth/authorize")
def authorize(request: Request):
    params, error = _authorize_params(dict(request.query_params))
    if error:
        return _safe_json_error(400, error, "The authorization request is invalid.")
    user, csrf = _session(request)
    encoded = urlencode(dict(request.query_params))
    if not user:
        login_csrf = secrets.token_urlsafe(24)
        body = (
            "<p>Sign in to OPOSITE to connect this AI client.</p>"
            f"<form method='post' action='/oauth/login-form'><input type='hidden' name='authorize_query' value='{html.escape(encoded, quote=True)}'>"
            f"<input type='hidden' name='login_csrf' value='{login_csrf}'>"
            "<label>Email</label><input name='email' type='email' autocomplete='username' required>"
            "<label>Password</label><input name='password' type='password' autocomplete='current-password' required>"
            "<button>Sign in and continue</button></form><p class='muted'>Only verified OPOSITE accounts can authorize a client.</p>"
        )
        response = _html_page("Connect an AI client", body)
        response.set_cookie("oposite_login_csrf", login_csrf, max_age=600, httponly=False, secure=True, samesite="lax", path="/")
        return response
    body = (
        f"<p><strong>{html.escape(params['client'].get('client_name','AI client'))}</strong> is requesting access to your OPOSITE account. This name is supplied by the client and is not independently verified.</p>"
        f"<p>OAuth redirect destination: <code>{html.escape(params['redirect_uri'])}</code></p>"
        "<p>Requested permissions:</p><ul>" + "".join("<li>" + html.escape(scope) + "</li>" for scope in params["scope"]) + "</ul>"
        + (
            "<p><strong>Execution permission:</strong> this client can execute an unexpired action only after you approve that exact request in OPOSITE. The normal Guardian, target-authorization, and rate-limit checks still apply. Do not grant this permission unless you intend to let this client run actions you approve.</p>"
            if "oposite:actions:execute" in params["scope"]
            else "<p>Action-request permission can only create a pending request for you to review in OPOSITE. It cannot run a tool. No tool runs until you approve the exact request, and execution permission must be granted separately.</p>"
        )
        + f"<form method='post' action='/oauth/consent'><input type='hidden' name='authorize_query' value='{html.escape(encoded, quote=True)}'>"
        f"<input type='hidden' name='csrf' value='{html.escape(csrf, quote=True)}'>"
        "<button name='decision' value='approve'>Approve connection</button>"
        "<button name='decision' value='deny' style='background:#444;color:white'>Deny</button></form>"
    )
    return _html_page("Review connection", body)


@router.post("/oauth/login-form")
async def authorize_login_form(request: Request):
    limited = _auth_rate_limit(request, "oauth-login", 10, 900)
    if limited:
        return limited
    try:
        form = _parse_form(await request.body())
        query_text = form.get("authorize_query", "")
        login_cookie = request.cookies.get("oposite_login_csrf", "")
        if not login_cookie or not secrets.compare_digest(login_cookie, form.get("login_csrf", "")):
            return _safe_json_error(403, "invalid_request", "Login form expired. Restart the connection.")
        params, error = _authorize_params({k: v[0] for k, v in parse_qs(query_text).items() if v})
        if error:
            return _safe_json_error(400, error, "The authorization request is invalid.")
        email = normalize_email(form.get("email", ""))
        rows = _select("oposite_users", "user_id,email,password_hash,email_verified_at,disabled_at", f"email_normalized=eq.{email}")
        if len(rows) != 1 or rows[0].get("disabled_at") or not rows[0].get("email_verified_at") or not verify_password(form.get("password", ""), rows[0].get("password_hash") or ""):
            return _html_page("Sign-in failed", "<p>Credentials are incorrect or the email is not verified.</p><p><a href='/oauth/authorize?" + html.escape(query_text, quote=True) + "'>Try again</a></p>")
        cookie, _csrf = _new_session(rows[0]["user_id"])
        response = RedirectResponse("/oauth/authorize?" + query_text, status_code=303)
        _cookie(response, cookie)
        response.set_cookie("oposite_csrf", _csrf, max_age=SESSION_TTL, httponly=False, secure=True, samesite="lax", path="/")
        response.delete_cookie("oposite_login_csrf", path="/", secure=True, httponly=False, samesite="lax")
        return response
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Sign-in is temporarily unavailable."})


@router.post("/oauth/consent")
async def consent(request: Request):
    limited = _auth_rate_limit(request, "consent", 20, 900)
    if limited:
        return limited
    try:
        form = _parse_form(await request.body())
        query_text = form.get("authorize_query", "")
        params, error = _authorize_params({k: v[0] for k, v in parse_qs(query_text).items() if v})
        if error:
            return _safe_json_error(400, error, "The authorization request is invalid.")
        user, _csrf = _session(request)
        if not user:
            return _safe_json_error(401, "login_required", "Sign in to OPOSITE first.")
        session_rows = _select(
            "oposite_auth_sessions", "session_hash,csrf_hash",
            f"session_hash=eq.{token_digest(request.cookies.get(COOKIE_NAME,''))}",
            "revoked_at=is.null",
        )
        if len(session_rows) != 1 or not _require_csrf(request, form.get("csrf", "")) or not secrets.compare_digest(session_rows[0]["csrf_hash"], token_digest(form.get("csrf", ""))):
            return _safe_json_error(403, "invalid_request", "The consent form expired. Restart the connection.")
        if form.get("decision") != "approve":
            target = params["redirect_uri"]
            return RedirectResponse(target + ("&" if "?" in target else "?") + urlencode({"error":"access_denied","state":params["state"]}), status_code=303)
        existing = _select("oposite_oauth_grants", "grant_id,scopes,revoked_at", f"user_id=eq.{user['user_id']}", f"client_id=eq.{params['client_id']}")
        if existing:
            grant = existing[0]
            grant_id = grant["grant_id"]
            if grant.get("revoked_at"):
                _patch("oposite_oauth_grants", {"grant_id": f"eq.{grant_id}"}, {"revoked_at": None, "scopes": params["scope"], "granted_at": _iso(_now())})
            elif set(grant.get("scopes") or []) != set(params["scope"]):
                # A changed consent scope replaces the prior grant scope. Revoke old
                # tokens so a previously broader access token cannot keep its rights.
                _patch("oposite_oauth_grants", {"grant_id": f"eq.{grant_id}", "revoked_at": "is.null"}, {"scopes": params["scope"], "granted_at": _iso(_now())})
                _patch("oposite_oauth_tokens", {"grant_id": f"eq.{grant_id}", "revoked_at": "is.null"}, {"revoked_at": _iso(_now())})
        else:
            _insert("oposite_oauth_grants", {"user_id": user["user_id"], "client_id": params["client_id"], "scopes": params["scope"]})
        code, _ = new_opaque_token()
        _insert("oposite_oauth_authorization_codes", {
            "code_hash": token_digest(code), "client_id": params["client_id"], "user_id": user["user_id"],
            "redirect_uri": params["redirect_uri"], "scopes": params["scope"],
            "code_challenge": params["challenge"], "code_challenge_method": "S256",
            "expires_at": _iso(_now() + timedelta(minutes=2)),
        })
        target = params["redirect_uri"]
        return RedirectResponse(target + ("&" if "?" in target else "?") + urlencode({"code": code, "state": params["state"]}), status_code=303)
    except Exception:
        return JSONResponse(status_code=503, content={"ok": False, "message": "Consent could not be recorded."})


@router.post("/oauth/token")
async def token(request: Request):
    limited = _auth_rate_limit(request, "token", 60, 60)
    if limited:
        return limited
    try:
        form = _parse_form(await request.body())
        grant_type = form.get("grant_type")
        if form.get("resource") != MCP_RESOURCE:
            return _safe_json_error(400, "invalid_target", "The requested MCP resource is invalid.")
        client_id = form.get("client_id", "")
        client = _client(client_id)
        if not client or client.get("token_endpoint_auth_method") != "none":
            return _safe_json_error(401, "invalid_client", "The public OAuth client is invalid.")
        if grant_type == "authorization_code":
            code = form.get("code", "")
            digest = token_digest(code)
            rows = _select("oposite_oauth_authorization_codes", "*", f"code_hash=eq.{digest}", f"client_id=eq.{client_id}", "consumed_at=is.null")
            if len(rows) != 1:
                return _safe_json_error(400, "invalid_grant", "The authorization code is invalid or already used.")
            row = rows[0]
            if row["redirect_uri"] != form.get("redirect_uri") or not verify_pkce_s256(form.get("code_verifier", ""), row["code_challenge"]):
                return _safe_json_error(400, "invalid_grant", "Redirect URI or PKCE verification failed.")
            if datetime.fromisoformat(row["expires_at"].replace("Z","+00:00")) <= _now():
                return _safe_json_error(400, "invalid_grant", "The authorization code has expired.")
            consumed = _patch("oposite_oauth_authorization_codes", {"code_hash":f"eq.{digest}","consumed_at":"is.null"}, {"consumed_at":_iso(_now())})
            if len(consumed) != 1:
                return _safe_json_error(400, "invalid_grant", "The authorization code has already been used.")
            grants = _select("oposite_oauth_grants", "grant_id,revoked_at", f"user_id=eq.{row['user_id']}", f"client_id=eq.{client_id}")
            if len(grants) != 1 or grants[0].get("revoked_at"):
                return _safe_json_error(400, "invalid_grant", "The authorization grant has been revoked.")
            grant_id = grants[0]["grant_id"]
            scopes = row["scopes"]
        elif grant_type == "refresh_token":
            raw = form.get("refresh_token", "")
            old_hash = token_digest(raw)
            tokens = _select("oposite_oauth_tokens", "token_id,grant_id,scopes,expires_at,revoked_at", f"token_hash=eq.{old_hash}", "token_type=eq.refresh")
            if len(tokens) != 1:
                return _safe_json_error(400, "invalid_grant", "The refresh token is invalid or expired.")
            old = tokens[0]
            # Bind the token to its owning OAuth client before any reuse response
            # can revoke a grant. A different client holding a leaked token must
            # not be able to revoke the legitimate client's connection.
            grants = _select("oposite_oauth_grants", "grant_id,client_id,revoked_at", f"grant_id=eq.{old['grant_id']}")
            if len(grants) != 1 or grants[0]["client_id"] != client_id:
                return _safe_json_error(400, "invalid_grant", "The refresh token grant is invalid.")
            if old.get("revoked_at"):
                if not grants[0].get("revoked_at"):
                    _patch("oposite_oauth_grants", {"grant_id": f"eq.{old['grant_id']}", "revoked_at": "is.null"}, {"revoked_at": _iso(_now())})
                    _patch("oposite_oauth_tokens", {"grant_id": f"eq.{old['grant_id']}", "revoked_at": "is.null"}, {"revoked_at": _iso(_now())})
                _event("oauth_refresh_reuse_detected", client_id=client_id)
                return _safe_json_error(400, "invalid_grant", "Refresh token reuse was detected. Reconnect this client.")
            if datetime.fromisoformat(old["expires_at"].replace("Z","+00:00")) <= _now():
                return _safe_json_error(400, "invalid_grant", "The refresh token is invalid or expired.")
            if grants[0].get("revoked_at"):
                return _safe_json_error(400, "invalid_grant", "The refresh token grant is invalid.")
            revoked = _patch("oposite_oauth_tokens", {"token_id":f"eq.{old['token_id']}","revoked_at":"is.null"}, {"revoked_at":_iso(_now())})
            if len(revoked) != 1:
                return _safe_json_error(400, "invalid_grant", "The refresh token has already been rotated.")
            grant_id, scopes = old["grant_id"], old["scopes"]
        else:
            return _safe_json_error(400, "unsupported_grant_type", "Only authorization_code and refresh_token are supported.")

        access, _ = new_opaque_token()
        refresh, _ = new_opaque_token()
        _insert("oposite_oauth_tokens", [
            {"grant_id":grant_id,"token_hash":token_digest(access),"token_type":"access","scopes":scopes,"expires_at":_iso(_now()+timedelta(seconds=ACCESS_TTL))},
            {"grant_id":grant_id,"token_hash":token_digest(refresh),"token_type":"refresh","scopes":scopes,"expires_at":_iso(_now()+timedelta(seconds=REFRESH_TTL))},
        ])
        return {"access_token":access,"token_type":"Bearer","expires_in":ACCESS_TTL,"refresh_token":refresh,"scope":" ".join(scopes)}
    except Exception:
        return JSONResponse(status_code=503, content={"error":"server_error","error_description":"Token service is temporarily unavailable."})


@router.post("/oauth/revoke")
async def revoke(request: Request):
    limited = _auth_rate_limit(request, "revoke", 30, 900)
    if limited:
        return limited
    try:
        form = _parse_form(await request.body())
        client_id = form.get("client_id", "")
        if not _client(client_id):
            return _safe_json_error(401, "invalid_client", "The OAuth client is invalid.")
        digest = token_digest(form.get("token", ""))
        rows = _select("oposite_oauth_tokens", "token_id,grant_id", f"token_hash=eq.{digest}", "revoked_at=is.null")
        if rows:
            grant = _select("oposite_oauth_grants", "client_id", f"grant_id=eq.{rows[0]['grant_id']}")
            if len(grant) == 1 and grant[0]["client_id"] == client_id:
                grant_id = rows[0]["grant_id"]
                _patch("oposite_oauth_grants", {"grant_id":f"eq.{grant_id}", "revoked_at":"is.null"}, {"revoked_at":_iso(_now())})
                _patch("oposite_oauth_tokens", {"grant_id":f"eq.{grant_id}", "revoked_at":"is.null"}, {"revoked_at":_iso(_now())})
                _event("oauth_grant_revoked", client_id=client_id)
        return JSONResponse(status_code=200, content={})
    except Exception:
        return JSONResponse(status_code=503, content={"error":"server_error","error_description":"Revocation is temporarily unavailable."})
