"""Guardian gate tests: no manual external-target pre-registration."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from guardian import guardian


class GuardianGateTests(unittest.TestCase):
    def _intent(self, risk):
        return SimpleNamespace(
            tool="port_scan",
            target="example.org",
            description="Scan example.org for open ports",
            risk=risk,
        )

    def test_external_target_runs_after_confirmation_without_saved_scope(self):
        with tempfile.TemporaryDirectory() as root:
            scope_file = Path(root) / "scope.json"
            audit_file = Path(root) / "audit.log"
            confirm = Mock(return_value=True)
            with patch.object(guardian, "SCOPE_FILE", scope_file), patch.object(
                guardian, "AUDIT_LOG", audit_file
            ):
                self.assertTrue(guardian.gate(self._intent("active"), confirm))
                confirm.assert_called_once()
                self.assertNotIn("example.org", guardian.load_scope())
                audit = audit_file.read_text(encoding="utf-8")
                self.assertIn('"event": "confirmed"', audit)
                self.assertNotIn("scope_check", audit)

    def test_active_target_can_be_cancelled(self):
        with tempfile.TemporaryDirectory() as root:
            confirm = Mock(return_value=False)
            with patch.object(guardian, "SCOPE_FILE", Path(root) / "scope.json"), patch.object(
                guardian, "AUDIT_LOG", Path(root) / "audit.log"
            ):
                self.assertFalse(guardian.gate(self._intent("active"), confirm))
                confirm.assert_called_once()

    def test_passive_lookup_needs_no_confirmation(self):
        with tempfile.TemporaryDirectory() as root:
            confirm = Mock(return_value=True)
            with patch.object(guardian, "SCOPE_FILE", Path(root) / "scope.json"), patch.object(
                guardian, "AUDIT_LOG", Path(root) / "audit.log"
            ):
                self.assertTrue(guardian.gate(self._intent("passive"), confirm))
                confirm.assert_not_called()

    def test_cli_and_tool_picker_do_not_call_scope_gate(self):
        root = Path(__file__).resolve().parents[1]
        cli_source = (root / "cli.py").read_text(encoding="utf-8")
        panel_source = (root / "gui" / "tools_panel.py").read_text(encoding="utf-8")
        self.assertNotIn("guardian.check_scope", cli_source)
        self.assertNotIn("guardian.check_scope", panel_source)
        self.assertNotIn("_confirm_intent_for_scope", panel_source)


if __name__ == "__main__":
    unittest.main()
