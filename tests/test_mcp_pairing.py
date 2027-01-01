"""Tests for single-use local MCP pairing and read-only scopes."""
from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from oposite_mcp import pairing


class PairingTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.store_patch = patch.object(pairing, "STORE_FILE", Path(self.tempdir.name) / "clients.json")
        self.audit_patch = patch.object(pairing, "AUDIT_FILE", Path(self.tempdir.name) / "mcp_audit.log")
        self.store_patch.start()
        self.audit_patch.start()

    def tearDown(self):
        self.audit_patch.stop()
        self.store_patch.stop()
        self.tempdir.cleanup()

    def _authorize_cli(self, client_format: str) -> str:
        code = pairing.issue_code(f"{client_format} config test")
        output = io.StringIO()
        argv = [
            "OPOSITE-MCP-Pair", "authorize", code,
            "--client-format", client_format,
            "--scopes", "oposite:status:read,oposite:catalog:read",
        ]
        with patch("sys.argv", argv), redirect_stdout(output):
            self.assertEqual(pairing._main(), 0)
        return output.getvalue()

    def test_pairing_code_is_single_use(self):
        code = pairing.issue_code("Test client")
        token, client = pairing.redeem_code(code)
        self.assertTrue(token.startswith("opm_"))
        self.assertEqual(client["label"], "Test client")
        with self.assertRaisesRegex(pairing.PairingError, "invalid"):
            pairing.redeem_code(code)

    def test_expired_pairing_code_is_rejected(self):
        code = pairing.issue_code("Expiry test")
        now = pairing._now()
        with patch.object(pairing, "_now", return_value=now + timedelta(minutes=20)):
            with self.assertRaisesRegex(pairing.PairingError, "expired"):
                pairing.redeem_code(code)

    def test_wrong_pairing_code_is_rejected(self):
        with self.assertRaisesRegex(pairing.PairingError, "invalid"):
            pairing.redeem_code("not-a-real-code")

    def test_tokens_are_isolated_by_client(self):
        token_a, client_a = pairing.redeem_code(pairing.issue_code("A"))
        token_b, client_b = pairing.redeem_code(pairing.issue_code("B"))
        self.assertNotEqual(client_a["client_id"], client_b["client_id"])
        self.assertEqual(pairing.authenticate(token_a)["client_id"], client_a["client_id"])
        self.assertEqual(pairing.authenticate(token_b)["client_id"], client_b["client_id"])

    def test_revocation_blocks_an_existing_token(self):
        token, client = pairing.redeem_code(pairing.issue_code("Revoke me"))
        pairing.revoke_client(client["client_id"])
        with self.assertRaisesRegex(pairing.PairingError, "revoked"):
            pairing.authenticate(token)

    def test_pairing_defaults_to_basic_read_only_scopes(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Read only"))
        self.assertEqual(set(client["allowed_scopes"]), set(pairing.DEFAULT_SCOPES))
        self.assertNotIn("oposite:scope:read", client["allowed_scopes"])

    def test_scope_permission_can_be_restricted_and_updated(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Restricted"))
        allowed = pairing.set_client_scopes(client["client_id"], "oposite:status:read")
        self.assertEqual(allowed, ["oposite:status:read"])
        self.assertEqual(pairing.list_clients()[0]["allowed_scopes"], ["oposite:status:read"])

    def test_unsupported_execution_scopes_are_rejected(self):
        with self.assertRaisesRegex(pairing.PairingError, "Unsupported MCP scope"):
            pairing.redeem_code(pairing.issue_code("No execution"), "oposite:actions:execute")

    def test_scope_read_is_explicitly_granted(self):
        token, _client = pairing.redeem_code(
            pairing.issue_code("Scope reader"),
            "oposite:status:read,oposite:scope:read",
        )
        client = pairing.require_scope(token, "oposite:scope:read")
        self.assertTrue(pairing.can_use_scope(client, "oposite:scope:read"))

    def test_pairing_cli_emits_local_client_config(self):
        output = self._authorize_cli("generic")
        decoder = json.JSONDecoder()
        payload, _end = decoder.raw_decode(output[output.index("{"):])
        entry = payload["mcpServers"]["oposite"]
        self.assertTrue(entry["env"]["OPOSITE_MCP_TOKEN"].startswith("opm_"))
        self.assertEqual(entry["args"], ["-m", "oposite_mcp.server"])

    def test_pairing_cli_supports_vscode_stdio_config(self):
        output = self._authorize_cli("vscode")
        decoder = json.JSONDecoder()
        payload, _end = decoder.raw_decode(output[output.index("{"):])
        entry = payload["servers"]["oposite"]
        self.assertEqual(entry["type"], "stdio")
        self.assertEqual(entry["args"], ["-m", "oposite_mcp.server"])

    def test_revoked_client_cannot_change_permissions(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Revoked"))
        pairing.revoke_client(client["client_id"])
        with self.assertRaisesRegex(pairing.PairingError, "revoked"):
            pairing.set_client_scopes(client["client_id"], "oposite:status:read")


if __name__ == "__main__":
    unittest.main()
