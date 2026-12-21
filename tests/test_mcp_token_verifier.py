from datetime import datetime, timedelta, timezone

import pytest

from backend.mcp_token_verifier import OpositeTokenVerifier
from backend.mcp_auth import token_digest


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


class _Client:
    payload = []

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def get(self, *args, **kwargs):
        return _Response(self.payload)


@pytest.mark.asyncio
async def test_verifier_accepts_active_access_token(monkeypatch):
    expiry = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    _Client.payload = [{
        "token_type": "access",
        "scopes": ["oposite:tools:read"],
        "expires_at": expiry,
        "revoked_at": None,
        "grant": {
            "user_id": "user-123",
            "client_id": "client-123",
            "scopes": ["oposite:tools:read"],
            "revoked_at": None,
        },
    }]
    monkeypatch.setattr("backend.mcp_token_verifier.httpx.AsyncClient", _Client)
    verifier = OpositeTokenVerifier("https://db.example", "server-secret", "https://oposite.example/mcp")
    result = await verifier.verify_token("opaque-access-token")
    assert result is not None
    assert result.subject == "user-123"
    assert result.client_id == "client-123"
    assert result.resource == "https://oposite.example/mcp"


@pytest.mark.asyncio
async def test_verifier_rejects_revoked_or_expired_token(monkeypatch):
    _Client.payload = [{
        "token_type": "access",
        "scopes": ["oposite:tools:read"],
        "expires_at": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat(),
        "revoked_at": None,
        "grant": {
            "user_id": "user-123",
            "client_id": "client-123",
            "scopes": ["oposite:tools:read"],
            "revoked_at": None,
        },
    }]
    monkeypatch.setattr("backend.mcp_token_verifier.httpx.AsyncClient", _Client)
    verifier = OpositeTokenVerifier("https://db.example", "server-secret", "https://oposite.example/mcp")
    assert await verifier.verify_token("opaque-access-token") is None


@pytest.mark.asyncio
async def test_verifier_rejects_missing_token(monkeypatch):
    monkeypatch.setattr("backend.mcp_token_verifier.httpx.AsyncClient", _Client)
    verifier = OpositeTokenVerifier("https://db.example", "server-secret", "https://oposite.example/mcp")
    assert await verifier.verify_token("") is None
