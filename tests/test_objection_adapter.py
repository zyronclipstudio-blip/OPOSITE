"""Argument-safety, installer, and failure-path tests for the Objection adapter."""

import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from engine.adapters import objection_adapter
from engine.adapters.base import LOCAL_ONLY_BINARIES
from engine import installer


class ObjectionAdapterTests(unittest.TestCase):
    @patch("engine.adapters.objection_adapter.check_binary", return_value=True)
    @patch("engine.adapters.objection_adapter.run")
    def test_runs_only_fixed_read_only_activity_listing_over_usb(self, mocked_run, _binary):
        mocked_run.return_value = SimpleNamespace(
            returncode=0,
            stdout="MainActivity\nSettingsActivity\nFound 2 activities\n",
            stderr="",
        )
        result = objection_adapter.scan_activities("com.example.app")
        self.assertTrue(result.ok)
        self.assertEqual(result.findings[0], "MainActivity")
        self.assertEqual(
            mocked_run.call_args.args[0],
            ["objection", "--name", "com.example.app", "run", "android", "hooking", "list", "activities"],
        )
        self.assertEqual(mocked_run.call_args.kwargs, {"timeout": 120})
        self.assertNotIn("--network", mocked_run.call_args.args[0])
        self.assertNotIn("--spawn", mocked_run.call_args.args[0])

    @patch("engine.adapters.objection_adapter.check_binary", return_value=True)
    @patch("engine.adapters.objection_adapter.run")
    def test_rejects_shell_or_cli_injection_in_package_name(self, mocked_run, _binary):
        for target in ("com.example.app;whoami", "com.example.app --spawn", "https://host/app", ""):
            with self.subTest(target=target):
                result = objection_adapter.scan_activities(target)
                self.assertFalse(result.ok)
                self.assertIn("valid Android package name", result.error)
        mocked_run.assert_not_called()

    @patch("engine.adapters.objection_adapter.check_binary", return_value=False)
    def test_reports_missing_local_dependency(self, _binary):
        result = objection_adapter.scan_activities("com.example.app")
        self.assertFalse(result.ok)
        self.assertIn("Python 3.11", result.error)

    @patch("engine.adapters.objection_adapter.check_binary", return_value=True)
    @patch("engine.adapters.objection_adapter.run", side_effect=subprocess.TimeoutExpired("objection", 120))
    def test_stops_on_timeout(self, _run, _binary):
        result = objection_adapter.scan_activities("com.example.app")
        self.assertFalse(result.ok)
        self.assertIn("120 seconds", result.error)

    @patch("engine.adapters.objection_adapter.check_binary", return_value=True)
    @patch("engine.adapters.objection_adapter.run", side_effect=OSError("not found"))
    def test_reports_unavailable_usb_or_frida_runtime(self, _run, _binary):
        result = objection_adapter.scan_activities("com.example.app")
        self.assertFalse(result.ok)
        self.assertIn("Frida Server or Gadget", result.error)

    @patch("engine.adapters.objection_adapter.check_binary", return_value=True)
    @patch("engine.adapters.objection_adapter.run")
    def test_reports_nonzero_exit(self, mocked_run, _binary):
        mocked_run.return_value = SimpleNamespace(returncode=2, stdout="", stderr="")
        result = objection_adapter.scan_activities("com.example.app")
        self.assertFalse(result.ok)
        self.assertIn("exited with code 2", result.error)

    def test_tool_is_local_only_and_installer_uses_official_package(self):
        self.assertIn("objection", LOCAL_ONLY_BINARIES)
        self.assertEqual(
            installer._MANUAL_DOWNLOAD_URLS["objection"],
            "https://github.com/sensepost/objection/releases",
        )
        self.assertEqual(
            installer._INSTALL_COMMANDS["objection"]["winget"],
            ["pip", "install", "objection"],
        )


if __name__ == "__main__":
    unittest.main()
