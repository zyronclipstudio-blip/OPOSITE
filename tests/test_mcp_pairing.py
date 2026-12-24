"""Tests for single-use pairing codes and per-client token management."""
from __future__ import annotations

import tempfile
from concurrent.futures import ThreadPoolExecutor
import unittest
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

    def test_approval_is_bound_to_exact_client_tool_and_target_and_is_single_use(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Approved"))
        with patch.object(pairing.guardian, "check_scope", return_value=True):
            approval = pairing.issue_approval(client["client_id"], "port_scan", "owned.example")
        with self.assertRaisesRegex(pairing.PairingError, "different client, tool, or target"):
            pairing.consume_approval("another-client", "port_scan", "owned.example", approval)
        with self.assertRaisesRegex(pairing.PairingError, "different client, tool, or target"):
            pairing.consume_approval(client["client_id"], "whois_scan", "owned.example", approval)
        with self.assertRaisesRegex(pairing.PairingError, "different client, tool, or target"):
            pairing.consume_approval(client["client_id"], "port_scan", "other.example", approval)
        pairing.consume_approval(client["client_id"], "port_scan", "owned.example", approval)
        with self.assertRaisesRegex(pairing.PairingError, "invalid, expired, or already used"):
            pairing.consume_approval(client["client_id"], "port_scan", "owned.example", approval)

    def test_approval_is_consumed_once_under_concurrent_calls(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Concurrent approval"))
        with patch.object(pairing.guardian, "check_scope", return_value=True):
            approval = pairing.issue_approval(client["client_id"], "port_scan", "owned.example")

        def consume():
            try:
                pairing.consume_approval(client["client_id"], "port_scan", "owned.example", approval)
                return "accepted"
            except pairing.PairingError:
                return "rejected"

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _index: consume(), range(2)))
        self.assertEqual(results.count("accepted"), 1)
        self.assertEqual(results.count("rejected"), 1)

    def test_approval_cannot_be_issued_for_out_of_scope_or_protected_target(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Scope test"))
        with patch.object(pairing.guardian, "check_scope", return_value=False):
            with self.assertRaisesRegex(pairing.PairingError, "not in Guardian scope"):
                pairing.issue_approval(client["client_id"], "port_scan", "outside.example")
        with patch.object(pairing, "is_protected_target", return_value=True):
            with self.assertRaisesRegex(pairing.PairingError, "protected target"):
                pairing.issue_approval(client["client_id"], "port_scan", "oposite.example")

    def test_expired_approval_is_rejected(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Expiry test"))
        now = pairing._now()
        with patch.object(pairing.guardian, "check_scope", return_value=True), patch.object(pairing, "_now", return_value=now):
            approval = pairing.issue_approval(client["client_id"], "port_scan", "owned.example")
        with patch.object(pairing, "_now", return_value=now + timedelta(minutes=3)):
            with self.assertRaisesRegex(pairing.PairingError, "expired"):
                pairing.consume_approval(client["client_id"], "port_scan", "owned.example", approval)

    def test_revoked_client_cannot_change_permissions(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Revoked"))
        pairing.revoke_client(client["client_id"])
        with self.assertRaisesRegex(pairing.PairingError, "revoked"):
            pairing.set_client_tools(client["client_id"], "whois_scan")


if __name__ == "__main__":
    unittest.main()
