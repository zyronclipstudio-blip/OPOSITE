"""Tests for single-use pairing codes and per-client token management."""
from __future__ import annotations

import io
import json
import tempfile
from contextlib import redirect_stdout
from concurrent.futures import ThreadPoolExecutor
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

from oposite_mcp import pairing


class PairingTests(unittest.TestCase):
    def test_active_permission_is_opt_in_and_still_requires_per_action_approval(self):
        from oposite_mcp.pairing import _client_environment

        self.assertEqual(_client_environment("token"), {"OPOSITE_MCP_TOKEN": "token"})
        self.assertEqual(
            _client_environment("token", allow_active=True),
            {
                "OPOSITE_MCP_TOKEN": "token",
                "OPOSITE_MCP_ALLOW_ACTIVE": "true",
            },
        )

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.store_patch = patch.object(pairing, "STORE_FILE", Path(self.tempdir.name) / "clients.json")
        self.audit_patch = patch.object(pairing, "AUDIT_FILE", Path(self.tempdir.name) / "mcp_audit.log")
        self.store_patch.start()
        self.audit_patch.start()

    def tearDown(self):
        self.audit_patch.stop()
        self.store_patch.stop()
        self.tempdir.cleanup()

    def _authorize_cli(self, client_format: str, extra_args: tuple[str, ...] = ()) -> str:
        code = pairing.issue_code(f"{client_format} config test")
        output = io.StringIO()
        argv = [
            "OPOSITE-MCP-Pair",
            "authorize",
            code,
            "--client-format",
            client_format,
            *extra_args,
        ]
        with patch.object(pairing.sys, "argv", argv), redirect_stdout(output):
            self.assertEqual(pairing._main(), 0)
        return output.getvalue()

    def _config_from_cli_output(self, output: str) -> dict:
        marker = "Add this entry to your AI client's configuration. Merge it with existing entries; keep the token private:\n"
        start = output.index(marker) + len(marker)
        end = output.index("\nThe token is shown once.", start)
        return json.loads(output[start:end])

    def test_authorize_generates_claude_desktop_cursor_and_generic_configs(self):
        for client_format in ("claude-desktop", "cursor", "generic"):
            with self.subTest(client_format=client_format):
                output = self._authorize_cli(client_format)
                config = self._config_from_cli_output(output)
                entry = config["mcpServers"]["oposite"]
                self.assertEqual(entry["command"], pairing.sys.executable)
                self.assertEqual(entry["args"], ["-m", "oposite_mcp.server"])
                token = entry["env"]["OPOSITE_MCP_TOKEN"]
                self.assertTrue(token.startswith("opm_"))
                self.assertEqual(output.count(token), 1)

    def test_authorize_generates_vscode_stdio_config(self):
        output = self._authorize_cli("vscode")
        entry = self._config_from_cli_output(output)["servers"]["oposite"]
        self.assertEqual(entry["type"], "stdio")
        self.assertEqual(entry["command"], pairing.sys.executable)
        self.assertEqual(entry["args"], ["-m", "oposite_mcp.server"])
        self.assertTrue(entry["env"]["OPOSITE_MCP_TOKEN"].startswith("opm_"))

    def test_authorize_generates_claude_code_command(self):
        output = self._authorize_cli("claude-code")
        self.assertIn("claude mcp add --transport stdio", output)
        self.assertIn(f'-- "{pairing.sys.executable}" -m oposite_mcp.server', output)
        token_line = next(line for line in output.splitlines() if "--env OPOSITE_MCP_TOKEN=" in line)
        token = token_line.split("--env OPOSITE_MCP_TOKEN=", 1)[1].split()[0]
        self.assertTrue(token.startswith("opm_"))
        self.assertEqual(output.count(token), 1)

    def test_authorize_uses_explicit_packaged_server_path(self):
        server = Path(self.tempdir.name) / "OPOSITE-MCP.exe"
        server.write_bytes(b"test executable placeholder")
        output = self._authorize_cli(
            "cursor",
            ("--server-executable", str(server)),
        )
        entry = self._config_from_cli_output(output)["mcpServers"]["oposite"]
        self.assertEqual(entry["command"], str(server.resolve()))
        self.assertEqual(entry["args"], [])

    def test_pairing_code_is_single_use(self):
        code = pairing.issue_code("Cursor")
        token, client = pairing.redeem_code(code)
        self.assertTrue(token.startswith("opm_"))
        self.assertEqual(client["label"], "Cursor")
        with self.assertRaises(pairing.PairingError):
            pairing.redeem_code(code)

    def test_expired_code_is_rejected(self):
        now = pairing._now()
        with patch.object(pairing, "_now", return_value=now):
            code = pairing.issue_code("Expired test")
        with patch.object(pairing, "_now", return_value=now + timedelta(minutes=6)):
            with self.assertRaisesRegex(pairing.PairingError, "expired"):
                pairing.redeem_code(code)

    def test_wrong_code_is_rejected(self):
        with self.assertRaises(pairing.PairingError):
            pairing.redeem_code("OP-not-a-real-code")

    def test_tokens_are_isolated_by_client(self):
        first = pairing.redeem_code(pairing.issue_code("Client A"))[0]
        second = pairing.redeem_code(pairing.issue_code("Client B"))[0]
        self.assertNotEqual(pairing.authenticate(first)["client_id"], pairing.authenticate(second)["client_id"])

    def test_revocation_blocks_existing_token(self):
        token, client = pairing.redeem_code(pairing.issue_code("Revocable"))
        pairing.revoke_client(client["client_id"])
        with self.assertRaisesRegex(pairing.PairingError, "revoked"):
            pairing.authenticate(token)

    def test_permissions_can_be_restricted_and_updated(self):
        token, client = pairing.redeem_code(pairing.issue_code("Limited"), "whois_scan")
        authenticated = pairing.authenticate(token)
        self.assertTrue(pairing.can_use_tool(authenticated, "whois_scan"))
        self.assertFalse(pairing.can_use_tool(authenticated, "port_scan"))
        pairing.set_client_tools(client["client_id"], "dns_scan,whois_scan")
        self.assertTrue(pairing.can_use_tool(pairing.authenticate(token), "dns_scan"))

    def test_approval_is_bound_to_exact_client_tool_and_target_and_is_single_use(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Approved"))
        with patch.object(pairing.guardian, "check_scope", return_value=True):
            approval = pairing.issue_approval(client["client_id"], "port_scan", "owned.example")
        with self.assertRaisesRegex(pairing.PairingError, "different client, tool, or target"):
            pairing.consume_approval("another-client", "port_scan", "owned.example", approval)
        with self.assertRaisesRegex(pairing.PairingError, "different client, tool, or target"):
            pairing.consume_approval(client["client_id"], "whois_scan", "owned.example", approval)
        with self.assertRaisesRegex(pairing.PairingError, "different client, tool, or target"):
            pairing.consume_approval(client["client_id"], "port_scan", "other.example", approval)
        pairing.consume_approval(client["client_id"], "port_scan", "owned.example", approval)
        with self.assertRaisesRegex(pairing.PairingError, "invalid, expired, or already used"):
            pairing.consume_approval(client["client_id"], "port_scan", "owned.example", approval)

    def test_approval_is_consumed_once_under_concurrent_calls(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Concurrent approval"))
        with patch.object(pairing.guardian, "check_scope", return_value=True):
            approval = pairing.issue_approval(client["client_id"], "port_scan", "owned.example")

        def consume():
            try:
                pairing.consume_approval(client["client_id"], "port_scan", "owned.example", approval)
                return "accepted"
            except pairing.PairingError:
                return "rejected"

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _index: consume(), range(2)))
        self.assertEqual(results.count("accepted"), 1)
        self.assertEqual(results.count("rejected"), 1)

    def test_approval_cannot_be_issued_for_out_of_scope_or_protected_target(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Scope test"))
        with patch.object(pairing.guardian, "check_scope", return_value=False):
            with self.assertRaisesRegex(pairing.PairingError, "not in Guardian scope"):
                pairing.issue_approval(client["client_id"], "port_scan", "outside.example")
        with patch.object(pairing, "is_protected_target", return_value=True):
            with self.assertRaisesRegex(pairing.PairingError, "protected target"):
                pairing.issue_approval(client["client_id"], "port_scan", "oposite.example")

    def test_expired_approval_is_rejected(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Expiry test"))
        now = pairing._now()
        with patch.object(pairing.guardian, "check_scope", return_value=True), patch.object(pairing, "_now", return_value=now):
            approval = pairing.issue_approval(client["client_id"], "port_scan", "owned.example")
        with patch.object(pairing, "_now", return_value=now + timedelta(minutes=3)):
            with self.assertRaisesRegex(pairing.PairingError, "expired"):
                pairing.consume_approval(client["client_id"], "port_scan", "owned.example", approval)

    def test_revoked_client_cannot_change_permissions(self):
        _token, client = pairing.redeem_code(pairing.issue_code("Revoked"))
        pairing.revoke_client(client["client_id"])
        with self.assertRaisesRegex(pairing.PairingError, "revoked"):
            pairing.set_client_tools(client["client_id"], "whois_scan")


if __name__ == "__main__":
    unittest.main()
