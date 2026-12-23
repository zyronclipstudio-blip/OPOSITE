"""Tests for single-use pairing codes and per-client token management."""
from __future__ import annotations

import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from oposite_mcp import pairing


class PairingTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.store_patch = patch.object(pairing, "STORE_FILE", Path(self.tempdir.name) / "clients.json")
        self.store_patch.start()

    def tearDown(self):
        self.store_patch.stop()
        self.tempdir.cleanup()

    def test_pairing_code_is_single_use(self):
        code = pairing.issue_code("Cursor")
        token, client = pairing.redeem_code(code)
        self.assertTrue(token.startswith("opm_"))
        self.assertEqual(client["label"], "Cursor")
        with self.assertRaises(pairing.PairingError):
            pairing.redeem_code(code)

    def test_expired_code_is_rejected(self):
        now = pairing._now()
        with patch.object(pairing, "_now", return_value=now):
            code = pairing.issue_code("Expired test")
        with patch.object(pairing, "_now", return_value=now + timedelta(minutes=6)):
            with self.assertRaisesRegex(pairing.PairingError, "expired"):
                pairing.redeem_code(code)

    def test_wrong_code_is_rejected(self):
        with self.assertRaises(pairing.PairingError):
            pairing.redeem_code("OP-not-a-real-code")

    def test_tokens_are_isolated_by_client(self):
        first = pairing.redeem_code(pairing.issue_code("Client A"))[0]
        second = pairing.redeem_code(pairing.issue_code("Client B"))[0]
        self.assertNotEqual(pairing.authenticate(first)["client_id"], pairing.authenticate(second)["client_id"])

    def test_revocation_blocks_existing_token(self):
        token, client = pairing.redeem_code(pairing.issue_code("Revocable"))
        pairing.revoke_client(client["client_id"])
        with self.assertRaisesRegex(pairing.PairingError, "revoked"):
            pairing.authenticate(token)

    def test_permissions_can_be_restricted_and_updated(self):
        token, client = pairing.redeem_code(pairing.issue_code("Limited"), "whois_scan")
        authenticated = pairing.authenticate(token)
        self.assertTrue(pairing.can_use_tool(authenticated, "whois_scan"))
        self.assertFalse(pairing.can_use_tool(authenticated, "port_scan"))
        pairing.set_client_tools(client["client_id"], "dns_scan,whois_scan")
        self.assertTrue(pairing.can_use_tool(pairing.authenticate(token), "dns_scan"))

    def test_revoked_client_cannot_change_permissions(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Revoked"))
        pairing.revoke_client(client["client_id"])
        with self.assertRaisesRegex(pairing.PairingError, "revoked"):
            pairing.set_client_tools(client["client_id"], "whois_scan")


if __name__ == "__main__":
    unittest.main()
