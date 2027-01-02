"""Tests for safe Windows Kali/WSL environment management."""
import platform
import subprocess
import unittest
from unittest.mock import Mock

from engine.kali_environment import inspect_environment, install_kali


class KaliEnvironmentTests(unittest.TestCase):
    @unittest.skipUnless(platform.system() == "Windows", "Windows runner integration probe")
    def test_windows_runner_can_probe_real_wsl_state_without_changing_it(self):
        state = inspect_environment()
        self.assertTrue(state.supported)
        self.assertTrue(state.summary)
        self.assertTrue(state.detail)
        if not state.wsl_available:
            self.assertEqual(state.summary, "WSL is not installed")
        elif state.kali_installed:
            self.assertIn(state.kali_wsl_version, (1, 2))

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
            ["wsl"], 0, "NAME STATE VERSION\nkali-linux Stopped 1\n", ""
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
            ["wsl"], 0, "NAME STATE VERSION\nkali-linux Stopped 1\n", ""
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
        run = Mock(return_value=subprocess.CompletedProcess(["wsl"], 0, "NAME STATE VERSION\\n", ""))
        elevate = Mock(return_value=subprocess.CompletedProcess(
            ["wsl"], 0, "Kali installation started", ""
        ))
        result = install_kali(
            confirmed=True, system="Windows", which=lambda _: "wsl.exe",
            run=run, elevate=elevate,
        )
        self.assertEqual(result.returncode, 0)
        elevate.assert_called_once_with(
            "wsl.exe", ["--install", "--distribution", "kali-linux", "--no-launch"]
        )
        run.assert_called_once_with(
            ["wsl.exe", "--list", "--verbose"],
            capture_output=True, text=True, timeout=15, check=False,
        )

    def test_missing_wsl_enables_both_windows_features_and_requests_restart(self):
        run = Mock()
        elevate = Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
        result = install_kali(
            confirmed=True, system="Windows",
            which=lambda name: "dism.exe" if name == "dism.exe" else None,
            run=run, elevate=elevate,
        )
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout.startswith("RESTART_REQUIRED:"))
        self.assertEqual(elevate.call_count, 2)
        self.assertEqual(elevate.call_args_list[0].args, (
            "dism.exe",
            ["/online", "/enable-feature", "/featurename:Microsoft-Windows-Subsystem-Linux", "/all", "/norestart"],
        ))
        self.assertEqual(elevate.call_args_list[1].args, (
            "dism.exe",
            ["/online", "/enable-feature", "/featurename:VirtualMachinePlatform", "/all", "/norestart"],
        ))
        run.assert_not_called()

    def test_missing_wsl_feature_reports_failure_without_installing_kali(self):
        elevate = Mock(side_effect=[
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 5, "", "Access denied"),
        ])
        with self.assertRaisesRegex(RuntimeError, "Access denied"):
            install_kali(
                confirmed=True, system="Windows",
                which=lambda name: "dism.exe" if name == "dism.exe" else None,
                run=Mock(), elevate=elevate,
            )
        self.assertEqual(elevate.call_count, 2)

    def test_wsl_present_but_platform_unavailable_prepares_wsl_runtime(self):
        run = Mock(return_value=subprocess.CompletedProcess(
            ["wsl"], 1, "", "The Windows Subsystem for Linux optional component is not enabled."
        ))
        elevate = Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
        result = install_kali(
            confirmed=True, system="Windows", which=lambda _: "wsl.exe",
            run=run, elevate=elevate,
        )
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout.startswith("RESTART_REQUIRED:"))
        elevate.assert_called_once_with("wsl.exe", ["--install", "--no-distribution"])

    def test_missing_wsl_accepts_dism_restart_exit_code(self):
        elevate = Mock(side_effect=[
            subprocess.CompletedProcess([], 3010, "", ""),
            subprocess.CompletedProcess([], 3010, "", ""),
        ])
        result = install_kali(
            confirmed=True, system="Windows",
            which=lambda name: "dism.exe" if name == "dism.exe" else None,
            run=Mock(), elevate=elevate,
        )
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout.startswith("RESTART_REQUIRED:"))
        self.assertEqual(elevate.call_count, 2)

    def test_missing_wsl_uses_systemroot_dism_fallback(self):
        from unittest.mock import patch
        import os

        elevate = Mock(return_value=subprocess.CompletedProcess([], 0, "", ""))
        with patch.dict(os.environ, {"SystemRoot": r"C:\Windows"}), \
             patch("engine.kali_environment.os.path.isfile", return_value=True):
            result = install_kali(
                confirmed=True, system="Windows", which=lambda _: None,
                run=Mock(), elevate=elevate,
            )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(elevate.call_args_list[0].args[0], os.path.join(r"C:\Windows", "System32", "dism.exe"))

    def test_wsl_runtime_preparation_accepts_restart_exit_code(self):
        run = Mock(return_value=subprocess.CompletedProcess(
            ["wsl"], 1, "", "The WSL platform is not ready."
        ))
        elevate = Mock(return_value=subprocess.CompletedProcess([], 3010, "", ""))
        result = install_kali(
            confirmed=True, system="Windows", which=lambda _: "wsl.exe",
            run=run, elevate=elevate,
        )
        self.assertEqual(result.returncode, 0)
        self.assertTrue(result.stdout.startswith("RESTART_REQUIRED:"))
        elevate.assert_called_once_with("wsl.exe", ["--install", "--no-distribution"])

    def test_missing_dism_is_reported_without_running_commands(self):
        from unittest.mock import patch

        run = Mock()
        with patch("engine.kali_environment.os.path.isfile", return_value=False):
            with self.assertRaisesRegex(FileNotFoundError, "DISM"):
                install_kali(confirmed=True, system="Windows", which=lambda _: None, run=run)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
