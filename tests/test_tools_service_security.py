"""Security tests for the internal tools worker command boundary."""

import unittest
from unittest.mock import patch

from fastapi import HTTPException

from engine import registry
from tools_service import app as worker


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
