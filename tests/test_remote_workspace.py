"""Regression tests for remote temporary-workspace transfer and extraction."""

import base64
import io
import os
import tempfile
import subprocess
import sys
import unittest
import zipfile

from engine.adapters.remote_workspace import prepare_workspace, restore_workspace
from engine.adapters import base as adapter_base
from tools_service.app import (ExecuteIn, _extract_workspace, _configured_max_timeout,
                                _configured_max_concurrent_executions, _tokens_match,
                                _child_environment, _run_process)
from engine import installer


class RemoteWorkspaceTests(unittest.TestCase):
    def test_root_railway_preview_entrypoint_imports_worker_app(self):
        import pathlib
        import subprocess
        import sys

        repository_root = pathlib.Path(__file__).resolve().parents[1]
        result = subprocess.run(
            [sys.executable, "-c", "import main; assert main.app"],
            cwd=repository_root,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_tools_service_preview_entrypoint_imports_from_service_directory(self):
        import pathlib
        import subprocess
        import sys

        service_dir = pathlib.Path(__file__).resolve().parents[1] / "tools_service"
        result = subprocess.run(
            [sys.executable, "-c", "import main; assert main.app"],
            cwd=service_dir,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_binary_routes_to_registered_tool_tier(self):
        from engine import registry

        original = adapter_base._TOOLS_SERVICE_URLS.copy()
        original_legacy = adapter_base._LEGACY_TOOLS_SERVICE_URL
        original_zap = adapter_base._ZAP_TOOLS_SERVICE_URL
        try:
            adapter_base._TOOLS_SERVICE_URLS.update({
                "standard": "http://standard.internal",
                "pro": "http://pro.internal",
                "pro_max": "http://promax.internal",
            })
            adapter_base._LEGACY_TOOLS_SERVICE_URL = ""
            adapter_base._ZAP_TOOLS_SERVICE_URL = ""
            self.assertEqual(adapter_base._service_url_for_binary("nmap"), "http://standard.internal")
            self.assertEqual(adapter_base._service_url_for_binary("sherlock"), "http://pro.internal")
            self.assertEqual(adapter_base._service_url_for_binary("prowler"), "")
        finally:
            adapter_base._TOOLS_SERVICE_URLS.clear()
            adapter_base._TOOLS_SERVICE_URLS.update(original)
            adapter_base._LEGACY_TOOLS_SERVICE_URL = original_legacy
            adapter_base._ZAP_TOOLS_SERVICE_URL = original_zap

    def test_local_only_binary_availability_never_queries_cloud_workers(self):
        with unittest.mock.patch.object(adapter_base.shutil, "which", return_value=None):
            with unittest.mock.patch.object(adapter_base, "_remote_binary_available") as remote:
                for binary in ("docker-bench-security.sh", "prowler", "scout", "changeme"):
                    self.assertFalse(adapter_base.check_binary(binary))
        remote.assert_not_called()

    def test_local_execution_mode_disables_remote_workers_and_workspace_transfer(self):
        original_local = adapter_base._LOCAL_EXECUTION_ONLY
        original_urls = adapter_base._TOOLS_SERVICE_URLS.copy()
        original_legacy = adapter_base._LEGACY_TOOLS_SERVICE_URL
        original_zap = adapter_base._ZAP_TOOLS_SERVICE_URL
        original_token = adapter_base._TOOLS_SERVICE_TOKEN
        try:
            adapter_base._LOCAL_EXECUTION_ONLY = True
            adapter_base._TOOLS_SERVICE_URLS.update({
                "standard": "http://standard.internal",
                "pro": "http://pro.internal",
                "pro_max": "http://promax.internal",
            })
            adapter_base._LEGACY_TOOLS_SERVICE_URL = "http://legacy.internal"
            adapter_base._ZAP_TOOLS_SERVICE_URL = "http://zap.internal"
            adapter_base._TOOLS_SERVICE_TOKEN = "test-token"

            self.assertEqual(adapter_base._service_url_for_binary("nmap"), "")
            self.assertEqual(adapter_base._service_url_for_binary("httpx"), "")
            with unittest.mock.patch.object(adapter_base.shutil, "which", return_value=None):
                with unittest.mock.patch.object(adapter_base, "_remote_binary_available") as remote:
                    self.assertFalse(adapter_base.check_binary("nmap"))
                    self.assertFalse(adapter_base.check_binary("httpx"))
                remote.assert_not_called()

                local_result = subprocess.CompletedProcess(
                    args=["httpx"], returncode=0, stdout="local execution", stderr=""
                )
                with unittest.mock.patch.object(adapter_base, "_resolved_commands", return_value={}):
                    with unittest.mock.patch.object(adapter_base.subprocess, "run", return_value=local_result) as local_run:
                        with unittest.mock.patch.object(adapter_base, "_run_remote") as remote_run:
                            with unittest.mock.patch.object(adapter_base, "prepare_workspace") as stage_workspace:
                                result = adapter_base.run(["httpx", "-u", "https://example.org"])

            self.assertEqual(result.stdout, "local execution")
            local_run.assert_called_once()
            remote_run.assert_not_called()
            stage_workspace.assert_not_called()
        finally:
            adapter_base._LOCAL_EXECUTION_ONLY = original_local
            adapter_base._TOOLS_SERVICE_URLS.clear()
            adapter_base._TOOLS_SERVICE_URLS.update(original_urls)
            adapter_base._LEGACY_TOOLS_SERVICE_URL = original_legacy
            adapter_base._ZAP_TOOLS_SERVICE_URL = original_zap
            adapter_base._TOOLS_SERVICE_TOKEN = original_token

    def test_zap_worker_falls_back_to_tier_worker_when_not_configured(self):
        original = adapter_base._TOOLS_SERVICE_URLS.copy()
        original_legacy = adapter_base._LEGACY_TOOLS_SERVICE_URL
        original_zap = adapter_base._ZAP_TOOLS_SERVICE_URL
        try:
            adapter_base._TOOLS_SERVICE_URLS.update({
                "standard": "http://standard.internal",
                "pro": "http://pro.internal",
                "pro_max": "http://promax.internal",
            })
            adapter_base._LEGACY_TOOLS_SERVICE_URL = ""
            adapter_base._ZAP_TOOLS_SERVICE_URL = ""
            self.assertEqual(adapter_base._service_url_for_binary("zap-baseline.py"), "http://standard.internal")
            self.assertEqual(adapter_base._service_url_for_binary("zap-full-scan.py"), "http://pro.internal")
        finally:
            adapter_base._TOOLS_SERVICE_URLS.clear()
            adapter_base._TOOLS_SERVICE_URLS.update(original)
            adapter_base._LEGACY_TOOLS_SERVICE_URL = original_legacy
            adapter_base._ZAP_TOOLS_SERVICE_URL = original_zap

    def test_prepare_marks_only_referenced_temp_paths(self):
        with tempfile.TemporaryDirectory(prefix="oposite-remote-test-") as root:
            project = os.path.join(root, "src")
            os.makedirs(project)
            source = os.path.join(project, "main.py")
            with open(source, "w", encoding="utf-8") as output:
                output.write("print('hello')")

            command, archive_b64, error = prepare_workspace(["semgrep", "--config=auto", source])

            self.assertEqual(error, "")
            self.assertTrue(archive_b64)
            self.assertIn("__OPOSITE_TMP__/", command[-1])
            self.assertNotIn("__OPOSITE_TMP__", command[1])

    def test_prepare_emits_an_empty_workspace_for_commands_without_file_args(self):
        command, archive_b64, error = prepare_workspace(["nmap", "-sV", "192.0.2.10"])
        self.assertEqual(command, ["nmap", "-sV", "192.0.2.10"])
        self.assertEqual(error, "")
        self.assertIsNotNone(archive_b64)
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(archive_b64)), "r") as archive:
            self.assertEqual(archive.namelist(), [])

    def test_prepare_preserves_empty_directories(self):
        with tempfile.TemporaryDirectory(prefix="oposite-remote-test-") as root:
            empty_dir = os.path.join(root, "empty-project")
            os.makedirs(empty_dir)

            command, archive_b64, error = prepare_workspace(["semgrep", empty_dir])

            self.assertEqual(error, "")
            self.assertTrue(archive_b64)
            archive_payload = base64.b64decode(archive_b64)
            with zipfile.ZipFile(io.BytesIO(archive_payload), "r") as archive:
                names = archive.namelist()
            self.assertTrue(any(name.endswith("empty-project/") for name in names))

    def test_restore_round_trips_file_contents(self):
        with tempfile.TemporaryDirectory(prefix="oposite-remote-test-") as root:
            target = os.path.join(root, "result.json")
            with open(target, "w", encoding="utf-8") as output:
                output.write("before")

            relative = os.path.relpath(target, tempfile.gettempdir()).replace(os.sep, "/")
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(relative, "after")

            restore_workspace(base64.b64encode(buffer.getvalue()).decode("ascii"))
            with open(target, encoding="utf-8") as source:
                self.assertEqual(source.read(), "after")

    def test_restore_rejects_path_traversal(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("../outside-oposite-test.txt", "must not be written")

        with self.assertRaises(ValueError):
            restore_workspace(base64.b64encode(buffer.getvalue()).decode("ascii"))

    def test_tools_service_rejects_path_traversal(self):
        for unsafe_name in ("../outside-oposite-test.txt", r"..\\outside-oposite-test.txt", "C:/outside-oposite-test.txt"):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr(unsafe_name, "must not be written")

            with tempfile.TemporaryDirectory(prefix="oposite-tools-test-") as root:
                with self.assertRaises(ValueError):
                    _extract_workspace(base64.b64encode(buffer.getvalue()).decode("ascii"), root)

    def test_backend_restore_rejects_windows_style_traversal(self):
        for unsafe_name in (r"..\\outside-oposite-test.txt", "C:/outside-oposite-test.txt"):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr(unsafe_name, "must not be written")

            with self.assertRaises(ValueError):
                restore_workspace(base64.b64encode(buffer.getvalue()).decode("ascii"))

    def test_remote_binary_check_retries_a_sleeping_railway_worker(self):
        class FakeResponse:
            def __init__(self, status_code, body=None):
                self.status_code = status_code
                self.body = body or {}
            def raise_for_status(self):
                return None
            def json(self):
                return self.body

        original_urls = adapter_base._TOOLS_SERVICE_URLS.copy()
        original_token = adapter_base._TOOLS_SERVICE_TOKEN
        try:
            adapter_base._TOOLS_SERVICE_URLS.update({
                "standard": "http://standard.internal",
                "pro": "",
                "pro_max": "",
            })
            adapter_base._TOOLS_SERVICE_TOKEN = "test-only-token"
            with unittest.mock.patch.object(
                adapter_base.httpx, "get",
                side_effect=[FakeResponse(502), FakeResponse(200, {"available": True})],
            ) as request:
                with unittest.mock.patch.object(adapter_base.time, "sleep"):
                    self.assertTrue(adapter_base._remote_binary_available("nmap"))
            self.assertEqual(request.call_count, 2)
        finally:
            adapter_base._TOOLS_SERVICE_URLS.clear()
            adapter_base._TOOLS_SERVICE_URLS.update(original_urls)
            adapter_base._TOOLS_SERVICE_TOKEN = original_token

    def test_remote_runner_rejects_non_object_json_response(self):
        class FakeResponse:
            def raise_for_status(self):
                return None
            def json(self):
                return ["not", "an", "object"]

        with unittest.mock.patch.object(adapter_base.httpx, "post", return_value=FakeResponse()):
            result = adapter_base._run_remote(["nmap", "example.test"], 30, None)
        self.assertEqual(result.returncode, -1)
        self.assertEqual(result.stdout, "")
        self.assertIn("invalid response", result.stderr)

    def test_remote_runner_rejects_invalid_output_field_types(self):
        class FakeResponse:
            def raise_for_status(self):
                return None
            def json(self):
                return {"returncode": "0", "stdout": {}, "stderr": ""}

        with unittest.mock.patch.object(adapter_base.httpx, "post", return_value=FakeResponse()):
            result = adapter_base._run_remote(["nmap", "example.test"], 30, None)
        self.assertEqual(result.returncode, -1)
        self.assertEqual(result.stdout, "")
        self.assertIn("invalid response", result.stderr)


    def test_worker_process_passes_stdin_to_commands_that_require_it(self):
        command = [sys.executable, "-c", "import sys; print(sys.stdin.read(), end='')"]
        returncode, stdout, stderr = _run_process(
            command, 5, "stdin-payload", None,
            {"PATH": os.environ.get("PATH", "")},
        )
        self.assertEqual(returncode, 0, stderr)
        self.assertEqual(stdout, "stdin-payload")

    def test_worker_timeout_is_configurable_but_hard_capped(self):
        self.assertEqual(_configured_max_timeout("280"), 280)
        self.assertEqual(_configured_max_timeout("380"), 380)
        self.assertEqual(_configured_max_timeout("9999"), 380)
        self.assertEqual(_configured_max_timeout("invalid"), 280)
        self.assertEqual(_configured_max_timeout("-10"), 1)

    def test_worker_concurrency_config_is_safe_and_bounded(self):
        self.assertEqual(_configured_max_concurrent_executions("3"), 3)
        self.assertEqual(_configured_max_concurrent_executions("8"), 8)
        self.assertEqual(_configured_max_concurrent_executions("99"), 8)
        self.assertEqual(_configured_max_concurrent_executions("0"), 1)
        self.assertEqual(_configured_max_concurrent_executions("-4"), 1)
        self.assertEqual(_configured_max_concurrent_executions("invalid"), 3)

    def test_tools_service_rejects_null_bytes_in_command_arguments(self):
        with self.assertRaises(ValueError):
            ExecuteIn(cmd=["nmap", "example.test\x00--script"])


    def test_installer_recognizes_tiered_remote_workers(self):
        with unittest.mock.patch.dict(
            os.environ, {"TOOLS_SERVICE_STANDARD_URL": "http://standard.internal"}
        ):
            with unittest.mock.patch.object(adapter_base, "_TOOLS_SERVICE_URLS", {
                "standard": "http://standard.internal", "pro": "", "pro_max": ""
            }):
                with unittest.mock.patch.object(installer.shutil, "which", return_value=None):
                    prompts = []
                    ready = installer.offer_install("nmap", lambda prompt: prompts.append(prompt) or False)

        self.assertTrue(ready)
        self.assertEqual(prompts, [])


    def test_worker_token_comparison_rejects_empty_and_wrong_tokens(self):
        self.assertTrue(_tokens_match("same-secret", "same-secret"))
        self.assertFalse(_tokens_match("", "same-secret"))
        self.assertFalse(_tokens_match("wrong", "same-secret"))

    def test_worker_child_environment_excludes_backend_secrets(self):
        with unittest.mock.patch.dict(os.environ, {
            "TOOLS_SERVICE_TOKEN": "internal-secret",
            "SUPABASE_SERVICE_ROLE_KEY": "database-secret",
            "RANDOM_PASSWORD": "password-secret",
            "PATH": os.environ.get("PATH", ""),
            "OPOSITE_TOOL_DEMO_KEY": "explicit-tool-secret",
        }, clear=True):
            child_env = _child_environment()
        self.assertNotIn("TOOLS_SERVICE_TOKEN", child_env)
        self.assertNotIn("SUPABASE_SERVICE_ROLE_KEY", child_env)
        self.assertNotIn("RANDOM_PASSWORD", child_env)
        self.assertIn("PATH", child_env)
        self.assertEqual(child_env["OPOSITE_TOOL_DEMO_KEY"], "explicit-tool-secret")

    def test_worker_timeout_raises_after_killing_process_group(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            _run_process(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                1, None, None, {"PATH": os.environ.get("PATH", "")},
            )



if __name__ == "__main__":
    unittest.main()
