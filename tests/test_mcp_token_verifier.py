from datetime import datetime, timedelta, timezone
import unittest

from backend.mcp_token_verifier import OpositeTokenVerifier


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


class _Client:
    payload = []
    last_params = None

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def get(self, *args, **kwargs):
        _Client.last_params = kwargs.get("params")
        return _Response(self.payload)


class OpositeTokenVerifierTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.verifier = OpositeTokenVerifier(
            "https://db.example",
            "server-secret",
            "https://oposite.example/mcp",
        )

    async def test_accepts_active_access_token_and_maps_identity(self):
        _Client.payload = [{
            "token_type": "access",
            "scopes": ["oposite:tools:read"],
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
            "revoked_at": None,
            "grant": {
                "user_id": "user-123",
                "client_id": "client-123",
                "scopes": ["oposite:tools:read"],
                "revoked_at": None,
                "user": {"disabled_at": None, "email_verified_at": "2026-12-21T00:00:00+00:00"},
                "client": {"disabled_at": None},
            },
        }]
        from unittest.mock import patch
        with patch("backend.mcp_token_verifier.httpx.AsyncClient", _Client):
            result = await self.verifier.verify_token("opaque-access-token")
        self.assertIsNotNone(result)
        self.assertEqual(result.subject, "user-123")
        self.assertEqual(result.client_id, "client-123")
        self.assertEqual(result.resource, "https://oposite.example/mcp")
        self.assertIn("user:oposite_users", _Client.last_params["select"])
        self.assertIn("client:oposite_oauth_clients", _Client.last_params["select"])

    async def test_rejects_disabled_account(self):
        _Client.payload = [{
            "token_type": "access",
            "scopes": ["oposite:tools:read"],
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
            "revoked_at": None,
            "grant": {
                "user_id": "user-123",
                "client_id": "client-123",
                "scopes": ["oposite:tools:read"],
                "revoked_at": None,
                "user": {"disabled_at": "2026-12-21T00:00:00+00:00", "email_verified_at": "2026-12-21T00:00:00+00:00"},
                "client": {"disabled_at": None},
            },
        }]
        from unittest.mock import patch
        with patch("backend.mcp_token_verifier.httpx.AsyncClient", _Client):
            self.assertIsNone(await self.verifier.verify_token("opaque-access-token"))

    async def test_rejects_expired_token(self):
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
                "user": {"disabled_at": None, "email_verified_at": "2026-12-21T00:00:00+00:00"},
                "client": {"disabled_at": None},
            },
        }]
        from unittest.mock import patch
        with patch("backend.mcp_token_verifier.httpx.AsyncClient", _Client):
            self.assertIsNone(await self.verifier.verify_token("opaque-access-token"))

    async def test_rejects_revoked_grant(self):
        _Client.payload = [{
            "token_type": "access",
            "scopes": ["oposite:tools:read"],
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
            "revoked_at": None,
            "grant": {
                "user_id": "user-123",
                "client_id": "client-123",
                "scopes": ["oposite:tools:read"],
                "revoked_at": "2026-12-21T00:00:00+00:00",
                "user": {"disabled_at": None, "email_verified_at": "2026-12-21T00:00:00+00:00"},
                "client": {"disabled_at": None},
            },
        }]
        from unittest.mock import patch
        with patch("backend.mcp_token_verifier.httpx.AsyncClient", _Client):
            self.assertIsNone(await self.verifier.verify_token("opaque-access-token"))

    async def test_rejects_token_scope_removed_from_current_grant(self):
        _Client.payload = [{
            "token_type": "access",
            "scopes": ["oposite:tools:read", "oposite:actions:request"],
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(),
            "revoked_at": None,
            "grant": {
                "user_id": "user-123",
                "client_id": "client-123",
                "scopes": ["oposite:tools:read"],
                "revoked_at": None,
                "user": {"disabled_at": None, "email_verified_at": "2026-12-21T00:00:00+00:00"},
                "client": {"disabled_at": None},
            },
        }]
        from unittest.mock import patch
        with patch("backend.mcp_token_verifier.httpx.AsyncClient", _Client):
            self.assertIsNone(await self.verifier.verify_token("opaque-access-token"))

    async def test_rejects_missing_token(self):
        from unittest.mock import patch
        with patch("backend.mcp_token_verifier.httpx.AsyncClient", _Client):
            self.assertIsNone(await self.verifier.verify_token(""))


if __name__ == "__main__":
    unittest.main()
