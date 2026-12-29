"""Hardening tests for Guardian's local scope and audit controls."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from guardian import guardian


class GuardianHardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.scope = root / "scope.json"
        self.audit = root / "audit.log"
        self.scope.write_text(json.dumps({"authorized_targets": ["example.org"]}), encoding="utf-8")
        self.audit.touch()
        self.scope_patch = patch.object(guardian, "SCOPE_FILE", self.scope)
        self.audit_patch = patch.object(guardian, "AUDIT_LOG", self.audit)
        self.scope_patch.start()
        self.audit_patch.start()

    def tearDown(self):
        self.scope_patch.stop()
        self.audit_patch.stop()
        self.temp.cleanup()

    def test_protected_oposite_asset_is_blocked_even_if_in_scope(self):
        self.scope.write_text(
            json.dumps({"authorized_targets": ["oposite-preview.example"]}),
            encoding="utf-8",
        )
        self.assertFalse(guardian.check_scope("oposite-preview.example"))

    def test_protected_asset_cannot_be_added_to_scope(self):
        with self.assertRaises(guardian.ScopeError):
            guardian.add_to_scope("https://oposite-backend-production.up.railway.app")
        self.assertEqual(guardian.load_scope(), ["example.org"])

    def test_unlisted_target_is_blocked(self):
        self.assertFalse(guardian.check_scope("other.example"))

    def test_explicitly_scoped_target_is_allowed(self):
        self.assertTrue(guardian.check_scope("example.org"))

    def test_corrupt_scope_fails_closed_with_clear_error(self):
        self.scope.write_text("{broken", encoding="utf-8")
        with self.assertRaises(guardian.ScopeError):
            guardian.check_scope("example.org")

    def test_invalid_scope_shape_fails_closed(self):
        self.scope.write_text(json.dumps({"authorized_targets": "example.org"}), encoding="utf-8")
        with self.assertRaises(guardian.ScopeError):
            guardian.load_scope()

    def test_scope_write_is_valid_json_and_preserves_existing_targets(self):
        guardian.add_to_scope("new.example")
        self.assertEqual(guardian.load_scope(), ["example.org", "new.example"])
        self.assertFalse(list(self.scope.parent.glob(".scope-*.tmp")))

    def test_audit_log_does_not_store_raw_target_or_description(self):
        intent = SimpleNamespace(
            target="https://private.example/path?token=supersecret",
            description="Run sensitive test with password=supersecret",
        )
        guardian.record_decision(intent, "confirmed")
        contents = self.audit.read_text(encoding="utf-8")
        self.assertNotIn("private.example", contents)
        self.assertNotIn("supersecret", contents)
        self.assertIn("target_fingerprint", contents)
        self.assertIn("detail_fingerprint", contents)

    def test_audit_failure_prevents_gate_from_returning_allow(self):
        intent = SimpleNamespace(
            target="example.org", description="passive lookup",
            risk="passive", tool="whois_scan",
        )
        with patch.object(guardian, "_audit", side_effect=guardian.ScopeError("audit unavailable")):
            with self.assertRaises(guardian.ScopeError):
                guardian.gate(intent, lambda _intent: True)

    def test_passive_operation_with_empty_target_is_blocked(self):
        intent = SimpleNamespace(
            target="", description="passive lookup",
            risk="passive", tool="whois_scan",
        )
        self.assertFalse(guardian.gate(intent, lambda _intent: True))

    def test_passive_non_target_operation_may_run_without_scope(self):
        intent = SimpleNamespace(
            target=None, description="view local report",
            risk="passive", tool="report_view",
        )
        self.assertTrue(guardian.gate(intent, lambda _intent: True))

    def test_active_operation_requires_confirmation(self):
        intent = SimpleNamespace(
            target="example.org", description="active check",
            risk="active", tool="port_scan",
        )
        self.assertFalse(guardian.gate(intent, lambda _intent: False))

    def test_active_operation_without_target_is_blocked(self):
        intent = SimpleNamespace(
            target=None, description="active check",
            risk="active", tool="port_scan",
        )
        self.assertFalse(guardian.gate(intent, lambda _intent: True))


if __name__ == "__main__":
    unittest.main()
