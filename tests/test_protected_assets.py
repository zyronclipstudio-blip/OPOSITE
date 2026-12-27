"""Regression tests for the OPOSITE protected-assets denylist."""
import os
import socket
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

os.environ.setdefault("SUPABASE_URL", "https://unit-test.invalid")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "unit-test-key")

from fastapi import HTTPException

from backend import main as api
from engine import registry
from guardian.protected_assets import (
    ACTIVE_TARGET, command_targets_protected_asset, is_protected_target,
    is_non_public_ip_target, command_targets_non_public_ip,
)
from tools_service import app as worker


class ProtectedAssetsTests(unittest.TestCase):
    def test_brand_marker_is_case_insensitive_in_target_hostname(self):
        self.assertTrue(is_protected_target("https://OPOSITE-staging.example.net/health"))

    def test_known_oposite_deployments_are_blocked(self):
        self.assertTrue(is_protected_target("oposite-site.vercel.app"))
        self.assertTrue(is_protected_target("oposite-backend-production.up.railway.app"))
        self.assertTrue(is_protected_target("oposite-zap-tools.railway.internal"))
        self.assertTrue(is_protected_target("api.oposite-site.vercel.app"))

    def test_configured_domain_alias_is_blocked(self):
        with patch.dict(os.environ, {"OPOSITE_PROTECTED_DOMAINS": "secure.example.net"}):
            self.assertTrue(is_protected_target("https://sub.secure.example.net"))

    def test_configured_ip_range_is_blocked(self):
        with patch.dict(os.environ, {"OPOSITE_PROTECTED_IPS": "198.51.100.0/24"}):
            self.assertTrue(is_protected_target("https://198.51.100.42:8443"))

    def test_cloud_guard_blocks_non_public_ip_literals(self):
        for target in (
            "127.0.0.1", "http://10.0.0.8", "192.168.1.20:8080",
            "169.254.169.254", "::1", "[::1]", "http://[fc00::1]",
        ):
            with self.subTest(target=target):
                self.assertTrue(is_non_public_ip_target(target))

    def test_cloud_guard_blocks_legacy_numeric_loopback_ipv4_forms(self):
        # inet_aton-compatible forms accepted by common URL/network stacks.
        for target in (
            "127.1",
            "127.0.1",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "http://127.1:8080",
            "https://0x7f000001/admin",
        ):
            with self.subTest(target=target):
                self.assertTrue(is_non_public_ip_target(target))

    def test_cloud_guard_allows_public_ip_literals(self):
        self.assertFalse(is_non_public_ip_target("https://1.1.1.1"))
        self.assertFalse(is_non_public_ip_target("8.8.8.8"))
        self.assertFalse(is_non_public_ip_target("0x08080808"))

    def test_cloud_guard_rejects_hostname_resolving_to_private_address(self):
        private_record = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.12.0.8", 0))
        with patch("guardian.protected_assets.socket.getaddrinfo", return_value=[private_record]):
            self.assertTrue(is_non_public_ip_target("https://rebind.example.net"))

    def test_cloud_guard_allows_hostname_resolving_only_to_public_addresses(self):
        public_record = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        with patch("guardian.protected_assets.socket.getaddrinfo", return_value=[public_record]):
            self.assertFalse(is_non_public_ip_target("https://example.com"))

    def test_cloud_guard_fails_closed_when_hostname_cannot_be_verified(self):
        with patch("guardian.protected_assets.socket.getaddrinfo", side_effect=socket.gaierror):
            self.assertTrue(is_non_public_ip_target("unresolvable.example.net"))

    def test_cloud_guard_blocks_local_only_hostnames(self):
        for target in ("localhost", "service.internal", "printer.local", "box.home.arpa"):
            with self.subTest(target=target):
                self.assertTrue(is_non_public_ip_target(target))

    def test_cloud_guard_blocks_single_label_internal_hostnames_without_dns(self):
        with patch("guardian.protected_assets.socket.getaddrinfo") as resolve:
            for target in ("redis", "metadata", "http://metadata/latest", "postgres:5432"):
                with self.subTest(target=target):
                    self.assertTrue(is_non_public_ip_target(target))
            resolve.assert_not_called()

    def test_cloud_guard_preserves_local_file_targets(self):
        for target in ("main.py", "./src/main.py", "../src/main.py", r"C:\repo\src\main.py"):
            with self.subTest(target=target):
                self.assertFalse(is_non_public_ip_target(target))

    def test_cloud_guard_blocks_path_shaped_internal_hostnames(self):
        with patch("guardian.protected_assets.socket.getaddrinfo") as resolve:
            for target in ("metadata/path", "metadata.py/path", "redis/config"):
                with self.subTest(target=target):
                    self.assertTrue(is_non_public_ip_target(target))
            resolve.assert_not_called()

    def test_worker_rejects_single_label_internal_hostname_before_process(self):
        body = worker.ExecuteIn(cmd=["nmap", "redis"], target="redis")
        with patch.object(worker, "_TOKEN", "internal-secret"), patch.object(
            worker, "_run_process"
        ) as run_process:
            with self.assertRaises(HTTPException) as raised:
                worker.execute(body, x_internal_token="internal-secret")
        self.assertEqual(raised.exception.status_code, 403)
        run_process.assert_not_called()

    def test_cloud_guard_checks_legacy_ipv4_inside_command_flags(self):
        self.assertTrue(command_targets_non_public_ip(["--url=http://2130706433/admin"]))
        self.assertTrue(command_targets_non_public_ip(["--target=0x7f000001"]))

    def test_worker_rejects_private_target_before_process_execution(self):
        body = worker.ExecuteIn(cmd=["nmap", "127.0.0.1"], target="127.0.0.1")
        with patch.object(worker, "_TOKEN", "internal-secret"), patch.object(
            worker, "_run_process"
        ) as run_process:
            with self.assertRaises(HTTPException) as raised:
                worker.execute(body, x_internal_token="internal-secret")
        self.assertEqual(raised.exception.status_code, 403)
        run_process.assert_not_called()

    def test_worker_rejects_private_target_hidden_in_command(self):
        body = worker.ExecuteIn(
            cmd=["nmap", "--script-args", "url=http://192.168.1.1/"],
            target="https://example.org",
        )
        with patch.object(worker, "_TOKEN", "internal-secret"), patch.object(
            worker, "_run_process"
        ) as run_process:
            with self.assertRaises(HTTPException) as raised:
                worker.execute(body, x_internal_token="internal-secret")
        self.assertEqual(raised.exception.status_code, 403)
        run_process.assert_not_called()

    def test_worker_rejects_legacy_ipv4_before_process_execution(self):
        for target in ("127.1", "2130706433", "0x7f000001", "0177.0.0.1"):
            with self.subTest(target=target):
                body = worker.ExecuteIn(cmd=["nmap", target], target=target)
                with patch.object(worker, "_TOKEN", "internal-secret"), patch.object(
                    worker, "_run_process"
                ) as run_process:
                    with self.assertRaises(HTTPException) as raised:
                        worker.execute(body, x_internal_token="internal-secret")
                self.assertEqual(raised.exception.status_code, 403)
                run_process.assert_not_called()

    def test_unrelated_target_is_not_blocked(self):
        self.assertFalse(is_protected_target("https://example.org"))

    def test_uploaded_workspace_path_is_not_mistaken_for_a_target(self):
        self.assertFalse(is_protected_target("/tmp/oposite-upload-123/project"))

    def test_registry_blocks_before_calling_any_adapter(self):
        handler = Mock(return_value=SimpleNamespace(ok=True))
        with patch.dict(registry._REGISTRY, {"protected_test": handler}):
            result = registry.run("protected_test", "https://oposite-attacker.example")
        self.assertFalse(result.ok)
        self.assertIn("OPOSITE", result.error)
        handler.assert_not_called()

    def test_web_preview_blocks_protected_target(self):
        intent = SimpleNamespace(
            tool="port_scan",
            target="https://oposite-preview.example",
            description="Scan protected target",
            risk="active",
        )
        with patch.object(api, "_rate_limit_response", return_value=None), patch.object(
            api, "parse", return_value=intent
        ):
            result = api.api_parse(api.RequestIn(text="scan target"), api.Request({
                "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
                "method": "POST", "scheme": "https", "path": "/api/parse",
                "raw_path": b"/api/parse", "query_string": b"", "headers": [],
                "client": ("192.0.2.10", 12345), "server": ("oposite.test", 443),
            }))
        self.assertTrue(result["blocked"])
        self.assertFalse(result["ok"])

    def test_web_preview_blocks_private_ip_targets(self):
        intent = SimpleNamespace(
            tool="port_scan",
            target="127.0.0.1",
            description="Scan local target",
            risk="active",
        )
        with patch.object(api, "_rate_limit_response", return_value=None), patch.object(
            api, "parse", return_value=intent
        ):
            result = api.api_parse(api.RequestIn(text="scan local target"), api.Request({
                "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
                "method": "POST", "scheme": "https", "path": "/api/parse",
                "raw_path": b"/api/parse", "query_string": b"", "headers": [],
                "client": ("192.0.2.10", 12345), "server": ("oposite.test", 443),
            }))
        self.assertTrue(result["blocked"])
        self.assertIn("desktop app", result["message"])

    def test_worker_rejects_protected_target_before_spawning_process(self):
        body = worker.ExecuteIn(cmd=["nmap", "oposite-target.example"], target="oposite-target.example")
        with patch.object(worker, "_TOKEN", "internal-secret"), patch.object(
            worker.subprocess, "run"
        ) as run_process:
            with self.assertRaises(HTTPException) as raised:
                worker.execute(body, x_internal_token="internal-secret")
        self.assertEqual(raised.exception.status_code, 403)
        run_process.assert_not_called()

    def test_remote_worker_payload_receives_active_target(self):
        from engine.adapters import base

        response = Mock()
        response.raise_for_status.return_value = None
        response.json.return_value = {"returncode": 0, "stdout": "ok", "stderr": ""}
        token = ACTIVE_TARGET.set("https://example.org")
        try:
            with patch.object(base.httpx, "post", return_value=response) as post:
                base._run_remote(
                    ["nmap", "example.org"], timeout=10, input_text=None,
                    service_url="https://internal-worker.example",
                )
            payload = post.call_args.kwargs["json"]
            self.assertEqual(payload["target"], "https://example.org")
        finally:
            ACTIVE_TARGET.reset(token)

    def test_command_arguments_cannot_hide_protected_target_behind_flag(self):
        self.assertTrue(command_targets_protected_asset([
            "--url=https://oposite-backend-production.up.railway.app/health"
        ]))

    def test_worker_rejects_target_mismatch_before_spawning_process(self):
        body = worker.ExecuteIn(
            cmd=["nmap", "--script-args", "url=https://oposite-site.vercel.app"],
            target="https://example.org",
        )
        with patch.object(worker, "_TOKEN", "internal-secret"), patch.object(
            worker.subprocess, "run"
        ) as run_process:
            with self.assertRaises(HTTPException) as raised:
                worker.execute(body, x_internal_token="internal-secret")
        self.assertEqual(raised.exception.status_code, 403)
        run_process.assert_not_called()


class ProtectedStdinTests(unittest.TestCase):
    def test_worker_rejects_protected_target_in_stdin(self):
        body = worker.ExecuteIn(
            cmd=["ppmap", "-"],
            target="https://example.org",
            input_text="https://oposite-site.vercel.app/path",
        )
        with patch.object(worker, "_TOKEN", "internal-secret"), patch.object(
            worker.subprocess, "run"
        ) as run_process:
            with self.assertRaises(HTTPException) as raised:
                worker.execute(body, x_internal_token="internal-secret")
        self.assertEqual(raised.exception.status_code, 403)
        run_process.assert_not_called()

if __name__ == "__main__":
    unittest.main()
