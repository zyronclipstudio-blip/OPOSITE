import unittest
from unittest.mock import patch

from backend import mcp_oauth_server as oauth


class OAuthRequestValidationTests(unittest.TestCase):
    def setUp(self):
        self.client = {
            "client_id": "client-safe",
            "client_name": "Test client",
            "redirect_uris": ["https://client.example/callback"],
            "disabled_at": None,
        }

    def test_registration_does_not_disclose_existing_email(self):
        import asyncio
        import json
        from starlette.requests import Request

        body = json.dumps({"email": "existing@example.com", "password": "a-long-safe-password"}).encode()
        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}
        request = Request({
            "type": "http", "method": "POST", "path": "/auth/register",
            "headers": [(b"content-type", b"application/json")], "query_string": b"",
            "server": ("test", 80), "client": ("127.0.0.1", 1234), "scheme": "https",
        }, receive)
        with patch.object(oauth, "RESEND_KEY", "test-key"), patch.object(oauth, "EMAIL_FROM", "test@example.com"), patch.object(oauth, "_auth_rate_limit", return_value=None), patch.object(oauth, "_select", return_value=[{"user_id": "existing-user"}]), patch.object(oauth, "_insert") as insert:
            response = asyncio.run(oauth.register(request))
        self.assertEqual(response.status_code, 202)
        self.assertIn("If this address can be registered", response.body.decode())
        insert.assert_not_called()


    def test_email_verification_get_does_not_consume_token(self):
        row = {
            "token_hash": oauth.token_digest("verification-token"),
            "user_id": "user-1",
            "expires_at": (oauth._now() + oauth.timedelta(minutes=5)).isoformat(),
            "consumed_at": None,
        }
        with patch.object(oauth, "_select", return_value=[row]), patch.object(oauth, "_patch") as patch_row:
            response = oauth.verify_email("verification-token")
        self.assertEqual(response.status_code, 200)
        self.assertIn("method='post'", response.body.decode())
        self.assertIn("verification-token", response.body.decode())
        self.assertEqual(response.headers.get("referrer-policy"), "no-referrer")
        patch_row.assert_not_called()

    def test_email_verification_post_consumes_token_once(self):
        import asyncio
        from starlette.requests import Request

        body = b"token=verification-token"
        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}
        request = Request({
            "type": "http", "method": "POST", "path": "/auth/verify-email/confirm",
            "headers": [(b"content-type", b"application/x-www-form-urlencoded")],
            "query_string": b"", "server": ("test", 80),
            "client": ("127.0.0.1", 1234), "scheme": "https",
        }, receive)
        row = {
            "token_hash": oauth.token_digest("verification-token"),
            "user_id": "user-1",
            "expires_at": (oauth._now() + oauth.timedelta(minutes=5)).isoformat(),
            "consumed_at": None,
        }
        with (
            patch.object(oauth, "_select", return_value=[row]),
            patch.object(oauth, "_patch", side_effect=[[{"token_hash": row["token_hash"]}], [{"user_id": "user-1"}]]) as patch_row,
            patch.object(oauth, "_event") as audit,
        ):
            response = asyncio.run(oauth.verify_email_confirm(request))
        self.assertIn("Email verified", response.body.decode())
        self.assertEqual(patch_row.call_count, 2)
        audit.assert_called_once_with("email_verified", "user-1")

    def test_registration_rejects_malformed_or_non_absolute_redirect_uris(self):
        import asyncio
        import json
        from starlette.requests import Request

        invalid_uris = [
            "https:client.example/callback",
            "https:///callback",
            "https://client.example:bad/callback",
            "https://client.example:99999/callback",
            "https://[::1/callback",
        ]
        for uri in invalid_uris:
            with self.subTest(uri=uri):
                body = json.dumps({"client_name": "Test client", "redirect_uris": [uri]}).encode()
                async def receive():
                    return {"type": "http.request", "body": body, "more_body": False}
                request = Request({
                    "type": "http", "method": "POST", "path": "/oauth/register",
                    "headers": [(b"content-type", b"application/json")],
                    "query_string": b"", "server": ("test", 80),
                    "client": ("127.0.0.1", 1234), "scheme": "https",
                }, receive)
                with patch.object(oauth, "_auth_rate_limit", return_value=None), \
                     patch.object(oauth, "_insert") as insert:
                    response = asyncio.run(oauth.register_client(request))
                self.assertEqual(response.status_code, 400)
                self.assertIn("invalid_redirect_uri", response.body.decode())
                insert.assert_not_called()

    def test_authorization_accepts_registered_https_redirect_and_resource(self):
        request = {
            "response_type": "code",
            "client_id": "client-safe",
            "redirect_uri": "https://client.example/callback",
            "code_challenge": "A" * 43,
            "code_challenge_method": "S256",
            "scope": "oposite:tools:read",
            "resource": oauth.MCP_RESOURCE,
            "state": "opaque-state",
        }
        with patch.object(oauth, "_client", return_value=self.client):
            params, error = oauth._authorize_params(request)
        self.assertIsNone(error)
        self.assertEqual(params["client_id"], "client-safe")
        self.assertEqual(params["scope"], ["oposite:tools:read"])

    def test_authorization_requires_state(self):
        request = {
            "response_type": "code",
            "client_id": "client-safe",
            "redirect_uri": "https://client.example/callback",
            "code_challenge": "A" * 43,
            "code_challenge_method": "S256",
            "scope": "oposite:tools:read",
            "resource": oauth.MCP_RESOURCE,
        }
        with patch.object(oauth, "_client", return_value=self.client):
            params, error = oauth._authorize_params(request)
        self.assertIsNone(params)
        self.assertEqual(error, "invalid_request")

    def test_authorization_rejects_unregistered_redirect(self):
        request = {
            "response_type": "code",
            "client_id": "client-safe",
            "redirect_uri": "https://attacker.example/callback",
            "state": "opaque-state",
            "code_challenge": "A" * 43,
            "code_challenge_method": "S256",
            "scope": "oposite:tools:read",
            "resource": oauth.MCP_RESOURCE,
        }
        with patch.object(oauth, "_client", return_value=self.client):
            params, error = oauth._authorize_params(request)
        self.assertIsNone(params)
        self.assertEqual(error, "invalid_client")

    def test_authorization_rejects_wrong_resource(self):
        request = {
            "response_type": "code",
            "client_id": "client-safe",
            "redirect_uri": "https://client.example/callback",
            "code_challenge": "A" * 43,
            "code_challenge_method": "S256",
            "scope": "oposite:tools:read",
            "resource": "https://attacker.example/mcp",
            "state": "opaque-state",
        }
        with patch.object(oauth, "_client", return_value=self.client):
            params, error = oauth._authorize_params(request)
        self.assertIsNone(params)
        self.assertEqual(error, "invalid_target")

    def test_authorization_rejects_unknown_scope(self):
        request = {
            "response_type": "code",
            "client_id": "client-safe",
            "redirect_uri": "https://client.example/callback",
            "code_challenge": "A" * 43,
            "code_challenge_method": "S256",
            "scope": "admin",
            "resource": oauth.MCP_RESOURCE,
            "state": "opaque-state",
        }
        with patch.object(oauth, "_client", return_value=self.client):
            params, error = oauth._authorize_params(request)
        self.assertIsNone(params)
        self.assertEqual(error, "invalid_scope")

    def test_scanner_action_scopes_are_not_grantable(self):
        result, error = oauth._validate_authorization_query({
            "client_id": "test-client",
            "redirect_uri": "https://client.example/callback",
            "response_type": "code",
            "code_challenge": "challenge",
            "code_challenge_method": "S256",
            "scope": "oposite:actions:execute",
            "state": "state",
            "resource": oauth.MCP_RESOURCE,
        })
        self.assertIsNone(result)
        self.assertEqual(error, "invalid_scope")

    def test_foreign_client_cannot_trigger_refresh_token_reuse_revocation(self):
        import asyncio
        from urllib.parse import urlencode
        from starlette.requests import Request

        raw_refresh = "stolen-refresh-token"
        body = urlencode({
            "grant_type": "refresh_token",
            "resource": oauth.MCP_RESOURCE,
            "client_id": "client-safe",
            "refresh_token": raw_refresh,
        }).encode()
        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}
        request = Request({
            "type": "http", "method": "POST", "path": "/oauth/token",
            "headers": [(b"content-type", b"application/x-www-form-urlencoded")],
            "query_string": b"", "server": ("test", 80),
            "client": ("127.0.0.1", 1234), "scheme": "https",
        }, receive)
        token_row = {
            "token_id": "token-1",
            "grant_id": "grant-owned-by-another-client",
            "scopes": ["oposite:tools:read"],
            "expires_at": (oauth._now() + oauth.timedelta(minutes=5)).isoformat(),
            "revoked_at": oauth._iso(oauth._now()),
        }
        grant_row = {
            "grant_id": token_row["grant_id"],
            "client_id": "different-client",
            "revoked_at": None,
        }
        with (
            patch.object(oauth, "_auth_rate_limit", return_value=None),
            patch.object(oauth, "_client", return_value={**self.client, "token_endpoint_auth_method": "none"}),
            patch.object(oauth, "_select", side_effect=[[token_row], [grant_row]]),
            patch.object(oauth, "_patch") as patch_row,
            patch.object(oauth, "_event") as audit,
        ):
            response = asyncio.run(oauth.token(request))
        self.assertEqual(response.status_code, 400)
        self.assertIn("invalid_grant", response.body.decode())
        patch_row.assert_not_called()
        audit.assert_not_called()

    def test_consent_rejects_revoked_auth_session(self):
        import asyncio
        from starlette.requests import Request

        body = b"authorize_query=opaque&csrf=csrf-token&decision=approve"

        async def receive():
            return {"type": "http.request", "body": body, "more_body": False}

        cookie = f"{oauth.COOKIE_NAME}=opaque-cookie; oposite_csrf=csrf-token"
        request = Request({
            "type": "http", "method": "POST", "path": "/oauth/consent",
            "headers": [(b"cookie", cookie.encode()), (b"content-type", b"application/x-www-form-urlencoded")],
            "query_string": b"", "server": ("test", 80),
            "client": ("127.0.0.1", 1234), "scheme": "https",
        }, receive)

        params = {
            "redirect_uri": "https://client.example/callback",
            "state": "opaque-state",
            "client_id": "client-safe",
            "scope": ["oposite:tools:read"],
            "challenge": "A" * 43,
        }
        with (
            patch.object(oauth, "_auth_rate_limit", return_value=None),
            patch.object(oauth, "_parse_form", return_value={
                "authorize_query": "opaque", "csrf": "csrf-token", "decision": "approve"
            }),
            patch.object(oauth, "_authorize_params", return_value=(params, None)),
            patch.object(oauth, "_session", return_value=({"user_id": "user-owned"}, "csrf-token")),
            patch.object(oauth, "_require_csrf", return_value=True),
            patch.object(oauth, "_select", return_value=[]) as select,
            patch.object(oauth, "_insert") as insert,
        ):
            response = asyncio.run(oauth.consent(request))

        self.assertEqual(response.status_code, 403)
        self.assertIn("revoked_at=is.null", select.call_args.args)
        insert.assert_not_called()

    def test_form_parser_preserves_encoded_values(self):
        result = oauth._parse_form(b"client_id=abc&scope=oposite%3Atools%3Aread")
        self.assertEqual(result["scope"], "oposite:tools:read")


    def test_logout_rejects_missing_csrf(self):
        from starlette.requests import Request
        request = Request({
            "type": "http", "method": "POST", "path": "/auth/logout",
            "headers": [(b"cookie", b"oposite_auth=session-token")],
            "query_string": b"", "server": ("test", 80),
            "client": ("127.0.0.1", 1234), "scheme": "https",
        })
        with patch.object(oauth, "_session", return_value=({"user_id": "user-owned"}, "")), \
             patch.object(oauth, "_session_csrf_valid", return_value=False), \
             patch.object(oauth, "_patch") as patch_row:
            response = oauth.logout(request)
        self.assertEqual(response.status_code, 403)
        patch_row.assert_not_called()

    def test_mcp_audit_identity_sequence_is_backend_only(self):
        from pathlib import Path

        migration = (
            Path(__file__).resolve().parents[1]
            / "supabase"
            / "migrations"
            / "202612210002_oposite_identity_mcp_oauth.sql"
        )
        sql = migration.read_text(encoding="utf-8")
        self.assertRegex(
            sql,
            r"(?is)revoke\s+all\s+on\s+sequence\s+"
            r"public\.oposite_auth_events_event_id_seq\s+"
            r"from\s+anon\s*,\s*authenticated\s*;",
        )
        self.assertRegex(
            sql,
            r"(?is)grant\s+usage\s*,\s*select\s*,\s*update\s+"
            r"on\s+sequence\s+public\.oposite_auth_events_event_id_seq\s+"
            r"to\s+service_role\s*;",
        )


if __name__ == "__main__":
    unittest.main()
