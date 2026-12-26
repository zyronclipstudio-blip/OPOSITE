"""Tests for OPOSITE's local, read-only Android device check."""

import subprocess
import unittest
from unittest.mock import patch

from engine import registry
from engine.adapters import phoneinfoga_adapter
from gui.tool_operations import build_operation_intent
from guardian import guardian
from parser.dictionary import parse


class AndroidDeviceScanTests(unittest.TestCase):
    def _fake_adb(self, values=None, device_lines=None):
        values = values or {}
        if device_lines is None:
            device_lines = "SERIAL-PRIVATE device product:test model:test\n"
        calls = []

        def fake_run(command, **kwargs):
            calls.append((list(command), kwargs))
            if command[1:] == ["devices", "-l"]:
                return subprocess.CompletedProcess(
                    command, 0, stdout="List of devices attached\n" + device_lines, stderr=""
                )
            if len(command) >= 6 and command[-2] == "getprop":
                return subprocess.CompletedProcess(
                    command, 0, stdout=values.get(command[-1], "") + "\n", stderr=""
                )
            return subprocess.CompletedProcess(command, 1, stdout="", stderr="unexpected command")
        return calls, fake_run

    def test_reads_only_allowlisted_properties_and_does_not_expose_device_serial(self):
        values = {
            "ro.product.manufacturer": "Samsung",
            "ro.product.model": "SM-A705FN",
            "ro.product.device": "a70",
            "ro.build.version.release": "11",
            "ro.build.version.sdk": "30",
            "ro.build.version.security_patch": "2026-11-01",
            "ro.build.type": "user",
            "ro.debuggable": "0",
            "ro.secure": "1",
            "ro.boot.verifiedbootstate": "green",
            "ro.boot.flash.locked": "1",
            "ro.adb.secure": "1",
        }
        calls, fake_run = self._fake_adb(values)
        with patch.object(phoneinfoga_adapter, "find_adb", return_value="adb.exe"), patch.object(
            phoneinfoga_adapter.subprocess, "run", side_effect=fake_run
        ):
            result = phoneinfoga_adapter.scan("auto")
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.tool, "phone_scan")
        self.assertEqual(result.target, "connected Android device")
        self.assertIn("Model: SM-A705FN", result.findings)
        self.assertIn("Security patch level: 2026-11-01", result.findings)
        self.assertNotIn("SERIAL-PRIVATE", result.raw_output)
        self.assertEqual(calls[0][0][1:], ["devices", "-l"])
        expected = {
            "ro.product.manufacturer", "ro.product.model", "ro.product.device",
            "ro.build.version.release", "ro.build.version.sdk",
            "ro.build.version.security_patch", "ro.build.type", "ro.debuggable",
            "ro.secure", "ro.boot.verifiedbootstate", "ro.boot.flash.locked",
            "ro.adb.secure",
        }
        for command, kwargs in calls[1:]:
            self.assertEqual(command[1:3], ["-s", "SERIAL-PRIVATE"])
            self.assertEqual(command[3:5], ["shell", "getprop"])
            self.assertIn(command[5], expected)
            self.assertNotIn("install", command)
            self.assertNotIn("push", command)
            self.assertNotIn("pull", command)
            self.assertIs(kwargs["stdin"], subprocess.DEVNULL)

    def test_flags_insecure_device_configuration(self):
        values = {
            "ro.product.model": "Test device",
            "ro.debuggable": "1",
            "ro.secure": "0",
            "ro.adb.secure": "0",
            "ro.boot.flash.locked": "0",
            "ro.boot.verifiedbootstate": "orange",
            "ro.build.type": "userdebug",
        }
        _, fake_run = self._fake_adb(values)
        with patch.object(phoneinfoga_adapter, "find_adb", return_value="adb.exe"), patch.object(
            phoneinfoga_adapter.subprocess, "run", side_effect=fake_run
        ):
            result = phoneinfoga_adapter.scan("auto")
        self.assertTrue(result.ok)
        joined = "\n".join(result.findings)
        for expected in (
            "marked debuggable", "secure-build flag", "ADB authentication",
            "unlocked", "Verified Boot", "engineering or user-debug",
        ):
            self.assertIn(expected, joined)

    def test_missing_adb_fails_without_starting_a_process(self):
        with patch.object(phoneinfoga_adapter, "find_adb", return_value=None), patch.object(
            phoneinfoga_adapter.subprocess, "run"
        ) as run:
            result = phoneinfoga_adapter.scan("auto")
        self.assertFalse(result.ok)
        self.assertIn("official page", result.error)
        run.assert_not_called()

    def test_unauthorized_device_is_never_inspected(self):
        calls, fake_run = self._fake_adb(
            device_lines="SERIAL-PRIVATE unauthorized usb:1-2\n"
        )
        with patch.object(phoneinfoga_adapter, "find_adb", return_value="adb.exe"), patch.object(
            phoneinfoga_adapter.subprocess, "run", side_effect=fake_run
        ):
            result = phoneinfoga_adapter.scan("auto")
        self.assertFalse(result.ok)
        self.assertIn("approve its Android USB debugging trust prompt", result.error)
        self.assertEqual(len(calls), 1)

    def test_multiple_devices_are_rejected(self):
        calls, fake_run = self._fake_adb(
            device_lines="ONE device product:a\nTWO device product:b\n"
        )
        with patch.object(phoneinfoga_adapter, "find_adb", return_value="adb.exe"), patch.object(
            phoneinfoga_adapter.subprocess, "run", side_effect=fake_run
        ):
            result = phoneinfoga_adapter.scan("auto")
        self.assertFalse(result.ok)
        self.assertIn("More than one Android device", result.error)
        self.assertEqual(len(calls), 1)

    def test_only_auto_selection_is_accepted(self):
        with patch.object(phoneinfoga_adapter, "find_adb") as find_adb:
            result = phoneinfoga_adapter.scan("someone-elses-device")
        self.assertFalse(result.ok)
        find_adb.assert_not_called()

    def test_old_phone_number_lookup_phrase_is_not_a_device_scan(self):
        self.assertIsNone(parse("check the phone number +15551234567"))

    def test_english_commands_are_active_and_default_to_the_only_connected_device(self):
        intent = parse("scan my connected android phone")
        self.assertIsNotNone(intent)
        self.assertEqual(intent.tool, "phone_scan")
        self.assertEqual(intent.target, "auto")
        self.assertEqual(intent.risk, "active")
        explicit = parse("scan connected android device auto")
        self.assertIsNotNone(explicit)
        self.assertEqual(explicit.tool, "phone_scan")
        self.assertEqual(explicit.target, "auto")

    def test_tools_panel_operation_keeps_confirmation(self):
        intent = build_operation_intent(
            "phone_scan", "auto", "Scan the only connected Android device"
        )
        self.assertEqual(intent.tool, "phone_scan")
        self.assertEqual(intent.target, "auto")
        self.assertEqual(intent.risk, "active")
        self.assertTrue(registry.is_local_workspace_tool("phone_scan"))
        self.assertFalse(registry.is_paused("phone_scan"))
        approvals = []
        with patch.object(guardian, "_audit"):
            allowed = guardian.gate(
                intent,
                confirm_callback=lambda _intent: approvals.append(True) or True,
                skip_scope=registry.is_local_workspace_tool(intent.tool),
            )
        self.assertTrue(allowed)
        self.assertEqual(approvals, [True])


if __name__ == "__main__":
    unittest.main()
