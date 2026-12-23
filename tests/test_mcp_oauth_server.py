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

    def test_authorization_rejects_unregistered_redirect(self):
        request = {
            "response_type": "code",
            "client_id": "client-safe",
            "redirect_uri": "https://attacker.example/callback",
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
        }
        with patch.object(oauth, "_client", return_value=self.client):
            params, error = oauth._authorize_params(request)
        self.assertIsNone(params)
        self.assertEqual(error, "invalid_scope")

    def test_form_parser_preserves_encoded_values(self):
        result = oauth._parse_form(b"client_id=abc&scope=oposite%3Atools%3Aread")
        self.assertEqual(result["scope"], "oposite:tools:read")


if __name__ == "__main__":
    unittest.main()
