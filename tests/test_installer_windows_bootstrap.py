"""Windows installer routing and bootstrap regression tests."""

import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]

from engine import installer


class WindowsOneCommandInstallerTests(unittest.TestCase):
    def test_script_installs_requirements_in_private_environment_before_launch(self):
        script = (ROOT / "install.ps1").read_text(encoding="utf-8")

        self.assertIn('$venvDir = Join-Path $targetDir ".venv"', script)
        self.assertIn("$venvPython -m pip install --disable-pip-version-check -r", script)
        self.assertIn('& $venvPython (Join-Path $targetDir "cli.py")', script)
        self.assertNotIn("\npython cli.py", script)


class WindowsPipRoutingTests(unittest.TestCase):
    def test_python_tool_can_install_without_winget_when_real_pip_exists(self):
        with (
            patch.object(installer.platform, "system", return_value="Windows"),
            patch.object(installer, "_detect_platform", return_value="unknown"),
            patch.object(installer, "_real_pip_path", return_value=r"C:\\Python\\Scripts\\pip.exe"),
            patch.dict(installer._INSTALL_COMMANDS, {"sample-tool": {"winget": ["pip", "install", "sample-tool"]}}),
        ):
            self.assertEqual(
                installer.get_install_plan("sample-tool"),
                ("windows", ["pip", "install", "sample-tool"]),
            )

    def test_store_pip_alias_is_not_accepted_as_a_real_installer(self):
        store_alias = r"C:\\Users\\test\\AppData\\Local\\Microsoft\\WindowsApps\\pip.exe"
        with (
            patch.object(installer.platform, "system", return_value="Windows"),
            patch.object(installer, "_path_matches", return_value=[store_alias]),
        ):
            self.assertIsNone(installer._real_pip_path("pip"))

    def test_real_pip_is_preferred_over_store_alias(self):
        store_alias = r"C:\\Users\\test\\AppData\\Local\\Microsoft\\WindowsApps\\pip.exe"
        real_pip = r"C:\\Python312\\Scripts\\pip.exe"
        with (
            patch.object(installer.platform, "system", return_value="Windows"),
            patch.object(installer, "_path_matches", return_value=[store_alias, real_pip]),
        ):
            self.assertEqual(installer._real_pip_path("pip"), real_pip)

    def test_store_alias_triggers_python_bootstrap_when_winget_exists(self):
        command = ["pip", "install", "sample-tool"]
        with (
            patch.object(installer.platform, "system", return_value="Windows"),
            patch.object(installer, "_real_pip_path", return_value=None),
            patch.object(installer.shutil, "which", side_effect=lambda name: r"C:\\winget.exe" if name == "winget" else None),
        ):
            self.assertTrue(installer._needs_pip_bootstrap(command))


class WindowsImpacketScriptFallbackTests(unittest.TestCase):
    def test_find_delegation_plain_script_is_run_through_its_own_python(self):
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as temp_dir:
            scripts = Path(temp_dir) / "Scripts"
            scripts.mkdir()
            python_exe = Path(temp_dir) / "python.exe"
            pip_exe = scripts / "pip.exe"
            script = scripts / "findDelegation.py"
            python_exe.write_text("python placeholder", encoding="utf-8")
            pip_exe.write_text("pip placeholder", encoding="utf-8")
            script.write_text("print('help')", encoding="utf-8")

            installer.RESOLVED_COMMANDS.pop("findDelegation.py", None)
            with patch.object(installer, "_python_exe_near", return_value=str(python_exe)):
                self.assertTrue(
                    installer._try_module_fallback("findDelegation.py", str(pip_exe))
                )

            self.assertEqual(
                installer.RESOLVED_COMMANDS["findDelegation.py"],
                [str(python_exe), str(script)],
            )
            installer.RESOLVED_COMMANDS.pop("findDelegation.py", None)


class WindowsReleaseAssetSelectionTests(unittest.TestCase):
    def test_windows_never_selects_linux_or_macos_archives(self):
        assets = [
            {"name": "tool_linux_amd64.zip"},
            {"name": "tool_darwin_amd64.zip"},
            {"name": "tool-linux.tar.gz"},
        ]
        with patch.object(installer.platform, "system", return_value="Windows"):
            self.assertIsNone(installer._pick_release_asset(assets))

    def test_windows_prefers_a_windows_archive_over_foreign_archives(self):
        windows_asset = {"name": "tool_windows_amd64.zip"}
        assets = [
            {"name": "tool_linux_amd64.zip"},
            windows_asset,
            {"name": "tool_darwin_amd64.zip"},
        ]
        with patch.object(installer.platform, "system", return_value="Windows"):
            self.assertIs(installer._pick_release_asset(assets), windows_asset)

    def test_windows_prefers_exact_documented_executable_name(self):
        exact_asset = {"name": "winPEASany_ofs.exe"}
        assets = [
            {"name": "winPEASx86_ofs.exe"},
            {"name": "winPEASx64_ofs.exe"},
            exact_asset,
        ]
        with patch.object(installer.platform, "system", return_value="Windows"):
            self.assertIs(
                installer._pick_release_asset(assets, preferred_name="winPEASany_ofs.exe"),
                exact_asset,
            )


class DockerPackagedToolInstallTests(unittest.TestCase):
    def test_zap_image_is_pulled_and_runner_is_registered(self):
        from engine.adapters.base import _resolved_commands

        calls = []
        def fake_run(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

        with (
            patch.object(installer.shutil, "which", return_value=r"C:\\Docker\\docker.exe"),
            patch.object(installer.subprocess, "run", side_effect=fake_run),
            patch.object(installer, "_install_env", return_value={}),
        ):
            self.assertTrue(installer._install_docker_image_tool("zap-full-scan.py", lambda _: True))

        self.assertEqual(calls[0], ["docker", "pull", "ghcr.io/zaproxy/zaproxy:stable"])
        self.assertEqual(calls[1], ["docker", "image", "inspect", "ghcr.io/zaproxy/zaproxy:stable"])
        self.assertEqual(
            _resolved_commands()["zap-full-scan.py"],
            ["docker", "run", "--rm", "ghcr.io/zaproxy/zaproxy:stable", "zap-full-scan.py"],
        )

    def test_offer_install_routes_zap_to_local_docker_installer(self):
        from engine.adapters import base as adapter_base

        with (
            patch.object(installer.shutil, "which", return_value=None),
            patch.object(adapter_base, "_service_url_for_binary", return_value=""),
            patch.object(installer, "_install_docker_image_tool", return_value=True) as install_image,
        ):
            self.assertTrue(installer.offer_install("zap-full-scan.py", lambda _: True))
        install_image.assert_called_once_with("zap-full-scan.py", unittest.mock.ANY)

    def test_missing_docker_reports_prerequisite_without_prompting(self):
        with patch.object(installer.shutil, "which", return_value=None):
            self.assertFalse(installer._install_docker_image_tool("zap-baseline.py", lambda _: self.fail("unexpected prompt")))


if __name__ == "__main__":
    unittest.main()
