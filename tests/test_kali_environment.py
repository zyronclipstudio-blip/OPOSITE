"""Tests for safe Windows Kali/WSL environment management."""
import subprocess
import unittest
from unittest.mock import Mock

from engine.kali_environment import inspect_environment, install_kali


class KaliEnvironmentTests(unittest.TestCase):
    def test_non_windows_is_not_supported(self):
        state = inspect_environment(system="Linux")
        self.assertFalse(state.supported)
        self.assertFalse(state.kali_installed)

    def test_missing_wsl_is_reported_without_running_commands(self):
        run = Mock()
        state = inspect_environment(system="Windows", which=lambda _: None, run=run)
        self.assertTrue(state.supported)
        self.assertFalse(state.wsl_available)
        run.assert_not_called()

    def test_detects_kali_wsl2(self):
        run = Mock(return_value=subprocess.CompletedProcess(
            ["wsl"], 0, "NAME STATE VERSION\n* kali-linux Running 2\n", ""
        ))
        state = inspect_environment(system="Windows", which=lambda _: "wsl.exe", run=run)
        self.assertTrue(state.kali_installed)
        self.assertEqual(state.kali_wsl_version, 2)
        self.assertEqual(state.summary, "Kali Linux ready")

    def test_detects_kali_on_wsl1_as_needing_upgrade(self):
        run = Mock(return_value=subprocess.CompletedProcess(
            ["wsl"], 0, "NAME STATE VERSION\nkali-linux Stopped 1\n", ""
        ))
        state = inspect_environment(system="Windows", which=lambda _: "wsl.exe", run=run)
        self.assertTrue(state.kali_installed)
        self.assertEqual(state.kali_wsl_version, 1)
        self.assertEqual(state.summary, "Kali Linux needs WSL2")

    def test_setup_requires_explicit_confirmation(self):
        with self.assertRaises(PermissionError):
            install_kali(confirmed=False, system="Windows", which=lambda _: "wsl.exe", run=Mock())

    def test_existing_wsl1_kali_is_converted_to_wsl2(self):
        run = Mock(return_value=subprocess.CompletedProcess(
            ["wsl"], 0, "NAME STATE VERSION\\nkali-linux Stopped 1\\n", ""
        ))
        elevate = Mock(return_value=subprocess.CompletedProcess(
            ["wsl"], 0, "Conversion complete", ""
        ))
        result = install_kali(
            confirmed=True, system="Windows", which=lambda _: "wsl.exe",
            run=run, elevate=elevate,
        )
        self.assertEqual(result.returncode, 0)
        elevate.assert_called_once_with("wsl.exe", ["--set-version", "kali-linux", "2"])
        self.assertEqual(run.call_count, 1)

    def test_existing_wsl1_kali_uses_injected_visible_elevation_flow(self):
        run = Mock(return_value=subprocess.CompletedProcess(
            ["wsl"], 0, "NAME STATE VERSION\\nkali-linux Stopped 1\\n", ""
        ))
        elevate = Mock(return_value=subprocess.CompletedProcess(
            ["wsl"], 0, "Conversion complete", ""
        ))
        result = install_kali(
            confirmed=True, system="Windows", which=lambda _: "wsl.exe",
            run=run, elevate=elevate,
        )
        self.assertEqual(result.returncode, 0)
        elevate.assert_called_once_with("wsl.exe", ["--set-version", "kali-linux", "2"])

    def test_existing_wsl2_kali_is_not_reinstalled(self):
        run = Mock(return_value=subprocess.CompletedProcess(["wsl"], 0, "NAME STATE VERSION\nkali-linux Stopped 2\n", ""))
        result = install_kali(confirmed=True, system="Windows", which=lambda _: "wsl.exe", run=run)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(run.call_count, 1)
    def test_new_kali_install_uses_injected_visible_elevation_flow(self):
        run = Mock(return_value=subprocess.CompletedProcess(["wsl"], 0, "NAME STATE VERSION\n", ""))
        elevate = Mock(return_value=subprocess.CompletedProcess(["wsl"], 0, "installed", ""))
        result = install_kali(
            confirmed=True, system="Windows", which=lambda _: "wsl.exe",
            run=run, elevate=elevate,
        )
        self.assertEqual(result.returncode, 0)
        elevate.assert_called_once_with("wsl.exe", ["--install", "--distribution", "kali-linux", "--no-launch"])
    def test_setup_uses_fixed_kali_command_without_shell(self):
        run = Mock(return_value=subprocess.CompletedProcess(["wsl"], 0, "", ""))
        result = install_kali(confirmed=True, system="Windows", which=lambda _: "wsl.exe", run=run)
        self.assertEqual(result.returncode, 0)
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["wsl.exe", "--install", "--distribution", "kali-linux", "--no-launch"])
        self.assertFalse(kwargs.get("shell", False))
        self.assertEqual(kwargs["timeout"], 1800)


if __name__ == "__main__":
    unittest.main()
