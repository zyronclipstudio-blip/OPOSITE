"""Tests for independent authorized-target listing and revocation."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cli
from guardian import guardian


class CliScopeManagementTests(unittest.TestCase):
    def test_each_revoke_phrase_removes_only_the_requested_target(self):
        for phrase in (
            "scope remove owned.example",
            "remove owned.example from my scope",
            "revoke authorization for owned.example",
            "cancel authorization for owned.example",
        ):
            with self.subTest(phrase=phrase), patch.object(
                cli.guardian, "remove_from_scope"
            ) as remove, patch("builtins.print"):
                cli.handle_input(phrase)
                remove.assert_called_once_with("owned.example")

    def test_authorized_target_list_alias_prints_all_saved_targets(self):
        with patch.object(
            cli.guardian,
            "load_scope",
            return_value=["first-owned.example", "second-owned.example"],
        ), patch("builtins.print") as output:
            cli.handle_input("list authorized targets")

        printed = "\n".join(str(call.args[0]) for call in output.call_args_list)
        self.assertIn("first-owned.example", printed)
        self.assertIn("second-owned.example", printed)

    def test_revoking_one_target_does_not_revoke_other_targets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scope_file = root / "scope.json"
            audit_log = root / "audit.log"
            with patch.object(guardian, "SCOPE_FILE", scope_file), patch.object(
                guardian, "AUDIT_LOG", audit_log
            ):
                guardian.add_to_scope("first-owned.example")
                guardian.add_to_scope("second-owned.example")
                guardian.remove_from_scope("first-owned.example")

                self.assertEqual(
                    guardian.load_scope(),
                    ["second-owned.example"],
                )
                self.assertFalse(guardian.check_scope("first-owned.example"))
                self.assertTrue(guardian.check_scope("second-owned.example"))


if __name__ == "__main__":
    unittest.main()
