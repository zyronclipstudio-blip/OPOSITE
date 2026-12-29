"""Security tests for the internal tools worker command boundary."""

import sys
import unittest
from unittest.mock import patch

from fastapi import HTTPException

from engine import registry
from tools_service import app as worker
from guardian.protected_assets import command_targets_non_public_ip


class ToolWorkerCommandAllowlistTests(unittest.TestCase):
    def test_allowlist_matches_registered_tool_binaries(self):
        expected = {binary for binary in registry._BINARY_NAMES.values() if binary} | {"paramspider-isolated"}
        self.assertEqual(worker._ALLOWED_EXECUTABLES, expected)

    def test_shells_and_general_purpose_interpreters_are_not_allowed(self):
        for executable in (
            "sh", "bash", "dash", "zsh", "cmd", "powershell", "pwsh",
            "python", "python3", "perl", "ruby", "node", "npm", "env",
        ):
            with self.subTest(executable=executable):
                with self.assertRaises(HTTPException) as raised:
                    worker._require_allowed_executable(executable)
                self.assertEqual(raised.exception.status_code, 403)

    def test_registered_binary_is_allowed(self):
        worker._require_allowed_executable("nmap")
        worker._require_allowed_executable("paramspider-isolated")

    def test_target_argument_guard_ignores_normal_cli_flags_and_ports(self):
        self.assertFalse(command_targets_non_public_ip(["-sV", "-p", "443"]))
        public_record = (2, 1, 6, "", ("93.184.216.34", 0))
        with patch("guardian.protected_assets.socket.getaddrinfo", return_value=[public_record]):
            self.assertFalse(command_targets_non_public_ip(["-sV", "-p", "443", "example.org"]))

    def test_target_argument_guard_still_rejects_explicit_private_targets(self):
        self.assertTrue(command_targets_non_public_ip(["--target", "redis"]))
        self.assertTrue(command_targets_non_public_ip(["--url=https://127.0.0.1/admin"]))
        self.assertTrue(command_targets_non_public_ip(["--target=2130706433"]))

    def test_target_argument_guard_checks_nested_scanner_arguments(self):
        self.assertTrue(command_targets_non_public_ip([
            "--script-args", "url=http://192.168.1.1/"
        ]))

    def test_remote_worker_is_disabled_without_verified_egress_filter(self):
        body = worker.ExecuteIn(
            cmd=["nmap", "93.184.216.34"],
            timeout=5,
            target="93.184.216.34",
        )
        with (
            patch.object(worker, "_TOKEN", "test-internal-token"),
            patch.object(worker, "_REMOTE_EGRESS_FILTER_VERIFIED", False),
            patch.object(worker, "_run_process") as run_process,
        ):
            with self.assertRaises(HTTPException) as raised:
                worker.execute(body, "test-internal-token")

        self.assertEqual(raised.exception.status_code, 503)
        self.assertIn("outbound filter", raised.exception.detail)
        run_process.assert_not_called()

    def test_has_tool_reports_unavailable_when_egress_filter_is_not_verified(self):
        with (
            patch.object(worker, "_TOKEN", "test-internal-token"),
            patch.object(worker, "_REMOTE_EGRESS_FILTER_VERIFIED", False),
            patch.object(worker.shutil, "which") as which,
        ):
            result = worker.has_tool("nmap", "test-internal-token")

        self.assertEqual(
            result,
            {"name": "nmap", "available": False, "execution_disabled": True},
        )
        which.assert_not_called()

    def test_health_reports_remote_execution_gate(self):
        with patch.object(worker, "_REMOTE_EGRESS_FILTER_VERIFIED", False):
            result = worker.health()

        self.assertFalse(result["execution_enabled"])
        self.assertTrue(result["ok"])

    def test_egress_filter_confirmation_requires_explicit_opt_in(self):
        for value in ("", "0", "false", "no", "off"):
            with self.subTest(value=value), patch.dict(
                worker.os.environ,
                {"OPOSITE_REMOTE_EGRESS_FILTER_VERIFIED": value},
            ):
                self.assertFalse(worker._configured_remote_egress_filter_verified())

        for value in ("1", "true", "yes"):
            with self.subTest(value=value), patch.dict(
                worker.os.environ,
                {"OPOSITE_REMOTE_EGRESS_FILTER_VERIFIED": value},
            ):
                self.assertTrue(worker._configured_remote_egress_filter_verified())

    def test_windows_timeout_uses_taskkill_to_terminate_process_tree(self):
        class FakeProcess:
            pid = 4242

            def __init__(self):
                self.killed = False

            def kill(self):
                self.killed = True

        process = FakeProcess()
        with (
            patch.object(worker.os, "name", "nt"),
            patch.object(worker.subprocess, "run") as run_taskkill,
        ):
            worker._terminate_process_tree(process)

        command = run_taskkill.call_args.args[0]
        self.assertEqual(command[-4:], ["/PID", "4242", "/T", "/F"])
        self.assertEqual(run_taskkill.call_args.kwargs["timeout"], 5)
        self.assertTrue(process.killed)

    def test_worker_process_streams_stdin_and_bounds_captured_output(self):
        script = (
            "import sys; data=sys.stdin.read(); print(data); "
            "sys.stdout.write('x' * 2000000); "
            "sys.stderr.write('y' * 2000000)"
        )
        returncode, stdout, stderr = worker._run_process(
            [sys.executable, "-c", script],
            timeout=15,
            input_text="worker-input",
            workspace=None,
            child_env=worker._child_environment(),
        )

        self.assertEqual(returncode, 0)
        self.assertTrue(stdout.startswith("worker-input"))
        self.assertLessEqual(len(stdout), worker._MAX_OUTPUT_CHARS + 1)
        self.assertLessEqual(len(stderr), worker._MAX_OUTPUT_CHARS + 1)
        self.assertGreater(len(stdout), worker._MAX_OUTPUT_CHARS)
        self.assertGreater(len(stderr), worker._MAX_OUTPUT_CHARS)

    def test_execute_rejects_shell_before_starting_a_process(self):
        body = worker.ExecuteIn(
            cmd=["sh", "-c", "id"],
            timeout=5,
            target="example.com",
        )
        with (
            patch.object(worker, "_TOKEN", "test-internal-token"),
            patch.object(worker, "_run_process") as run_process,
        ):
            with self.assertRaises(HTTPException) as raised:
                worker.execute(body, "test-internal-token")

        self.assertEqual(raised.exception.status_code, 403)
        run_process.assert_not_called()

    def test_has_tool_does_not_advertise_non_catalog_executables(self):
        with patch.object(worker, "_TOKEN", "test-internal-token"):
            with self.assertRaises(HTTPException) as raised:
                worker.has_tool("bash", "test-internal-token")

        self.assertEqual(raised.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
