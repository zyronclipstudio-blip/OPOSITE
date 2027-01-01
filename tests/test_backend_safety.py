"""Regression tests for OPOSITE's web-backend safety helpers."""

import os
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("SUPABASE_URL", "https://unit-test.invalid")
os.environ.setdefault("SUPABASE_SERVICE_ROLE_KEY", "unit-test-key")

from starlette.requests import Request

from backend import main as api
from backend.workspace_uploads import select_uploaded_target, write_uploaded_workspace
from engine.adapters import bloodhound_adapter


def make_request():
    return Request({
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/api/run",
        "raw_path": b"/api/run",
        "query_string": b"",
        "headers": [],
        "client": ("192.0.2.10", 12345),
        "server": ("oposite.test", 443),
    })


class BackendSafetyTests(unittest.TestCase):
    def test_active_pro_license_key_verifies_without_returning_private_fields(self):
        body = api.LicenseVerifyIn(license_key="OPOSITE-TEST-PRO-KEY")
        table = Mock()
        table.select_match.return_value = [{"tier": "pro", "active": True, "email": "private@example.com"}]
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_rate_limit_response", return_value=None
        ), patch.object(api, "_table", return_value=table):
            result = api.api_license_verify(body, make_request())

        self.assertEqual(result, {"valid": True, "tier": "pro"})
        table.select_match.assert_called_once_with(
            select="tier,active",
            license_key="OPOSITE-TEST-PRO-KEY",
            active="true",
        )

    def test_pro_max_license_is_rejected_until_that_tier_is_released(self):
        body = api.LicenseVerifyIn(license_key="OPOSITE-TEST-PRO-MAX")
        table = Mock()
        table.select_match.return_value = [{"tier": "pro_max", "active": True}]
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_rate_limit_response", return_value=None
        ), patch.object(api, "_table", return_value=table):
            result = api.api_license_verify(body, make_request())

        self.assertFalse(result["valid"])
        self.assertNotIn("tier", result)

    def test_unknown_or_inactive_pro_license_is_rejected(self):
        body = api.LicenseVerifyIn(license_key="OPOSITE-UNKNOWN-KEY")
        table = Mock()
        table.select_match.return_value = []
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_rate_limit_response", return_value=None
        ), patch.object(api, "_table", return_value=table):
            result = api.api_license_verify(body, make_request())

        self.assertFalse(result["valid"])
        self.assertNotIn("tier", result)

    def test_license_verification_fails_closed_when_rate_limit_storage_is_unavailable(self):
        from fastapi.responses import JSONResponse

        body = api.LicenseVerifyIn(license_key="OPOSITE-TEST-PRO-KEY")
        unavailable = JSONResponse(
            status_code=503,
            content={"ok": False, "message": "storage unavailable"},
        )
        with patch.object(api, "_rate_limit_response", return_value=unavailable), patch.object(
            api, "_table"
        ) as table:
            result = api.api_license_verify(body, make_request())

        self.assertEqual(result.status_code, 503)
        table.assert_not_called()

    def test_catalog_api_matches_the_live_registry_and_tiers(self):
        result = api.api_catalog()
        self.assertTrue(result["ok"])
        self.assertEqual(
            result["counts"],
            {tier: len(tools) for tier, tools in result["tiers"].items()},
        )
        ids = {tool["id"] for tier_tools in result["tiers"].values() for tool in tier_tools}
        self.assertEqual(ids, set(api.registry.list_registered()))
        self.assertTrue(all("name" in tool and "paused" in tool for tools in result["tiers"].values() for tool in tools))

    def test_hosted_run_endpoint_refuses_cloud_tool_execution(self):
        body = api.RunIn(text="scan example.com for open ports", session_id="12345678-1234-1234-1234-123456789012")
        with patch.object(api, "_is_hosted_runtime", return_value=True):
            response = api.api_run(body, make_request())
        self.assertFalse(response["ok"])
        self.assertTrue(response["local_only"])

    def test_target_scope_removes_credentials_from_network_target(self):
        self.assertEqual(
            api._target_scope("auditor:Secret123@192.0.2.10"),
            "192.0.2.10",
        )
        self.assertEqual(
            api._target_scope("https://auditor:Secret123@example.test/admin"),
            "https://example.test/admin",
        )

    def test_redaction_removes_userinfo_and_sensitive_parameters(self):
        value = (
            "scan https://auditor:Secret123@example.test "
            'with api_key=abc123 and password=hunter2 and '
            '{"access_token":"backend-json-token","password":"backend secret spaces"}'
        )
        redacted = api._redact_sensitive(value)
        self.assertNotIn("Secret123", redacted)
        self.assertNotIn("abc123", redacted)
        self.assertNotIn("hunter2", redacted)
        self.assertNotIn("backend-json-token", redacted)
        self.assertNotIn("backend secret spaces", redacted)
        self.assertIn("[REDACTED]", redacted)

    def test_active_authorization_requires_permission_attestation(self):
        fake_table = Mock()
        fake_table.select_match.return_value = [{"verified": False}]
        with patch.object(api, "_session_exists", return_value=True), patch.object(
            api, "_table", return_value=fake_table
        ):
            self.assertFalse(api._is_authorized(
                "12345678-1234-1234-1234-123456789012", "example.com"
            ))
        fake_table.select_match.return_value = [{"verified": True, "authorization_type": "bug_bounty", "authorization_attested_at": "2026-12-20T00:00:00+00:00"}]
        with patch.object(api, "_session_exists", return_value=True), patch.object(
            api, "_table", return_value=fake_table
        ):
            self.assertTrue(api._is_authorized(
                "12345678-1234-1234-1234-123456789012", "example.com"
            ))

    def test_active_api_run_requires_explicit_permission_confirmation(self):
        from types import SimpleNamespace

        session_id = "12345678-1234-1234-1234-123456789012"
        intent = SimpleNamespace(tool="nmap", target="example.com", risk="active")
        body = api.RunIn(
            text="scan example.com for open ports",
            session_id=session_id,
            permission_confirmed=False,
        )
        with patch.object(api, "_rate_limit_response", return_value=None), patch.object(
            api, "_session_exists", return_value=True
        ), patch.object(api, "parse", return_value=intent), patch.object(
            api.registry, "is_registered", return_value=True
        ), patch.object(api, "is_protected_target", return_value=False), patch.object(
            api, "_has_embedded_credentials", return_value=False
        ), patch.object(api, "_is_authorized") as authorized, patch.object(
            api.registry, "run"
        ) as run:
            result = api.api_run(body, make_request())

        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_permission_confirmation"])
        authorized.assert_not_called()
        run.assert_not_called()

    def test_active_api_run_still_requires_authorization_after_consent(self):
        from types import SimpleNamespace

        session_id = "12345678-1234-1234-1234-123456789012"
        intent = SimpleNamespace(tool="nmap", target="example.com", risk="active")
        body = api.RunIn(
            text="scan example.com for open ports",
            session_id=session_id,
            permission_confirmed=True,
        )
        with patch.object(api, "_rate_limit_response", return_value=None), patch.object(
            api, "_session_exists", return_value=True
        ), patch.object(api, "parse", return_value=intent), patch.object(
            api.registry, "is_registered", return_value=True
        ), patch.object(api, "is_protected_target", return_value=False), patch.object(
            api, "_has_embedded_credentials", return_value=False
        ), patch.object(api, "_is_authorized", return_value=False), patch.object(
            api.registry, "run"
        ) as run:
            result = api.api_run(body, make_request())

        self.assertFalse(result["ok"])
        self.assertTrue(result["needs_authorization"])
        run.assert_not_called()

    def test_active_api_run_executes_only_after_consent_and_permission_attestation(self):
        from types import SimpleNamespace

        session_id = "12345678-1234-1234-1234-123456789012"
        intent = SimpleNamespace(tool="nmap", target="example.com", risk="active")
        body = api.RunIn(
            text="scan example.com for open ports",
            session_id=session_id,
            permission_confirmed=True,
        )
        tool_result = SimpleNamespace(ok=True, findings=[], error="")
        with patch.object(api, "_rate_limit_response", return_value=None), patch.object(
            api, "_session_exists", return_value=True
        ), patch.object(api, "parse", return_value=intent), patch.object(
            api.registry, "is_registered", return_value=True
        ), patch.object(api, "is_protected_target", return_value=False), patch.object(
            api, "_has_embedded_credentials", return_value=False
        ), patch.object(api, "_is_authorized", return_value=True), patch.object(
            api.registry, "binary_for", return_value=None
        ), patch.object(api.registry, "run", return_value=tool_result) as run, patch.object(
            api, "_supabase_configured", False
        ), patch.object(api, "format_result", return_value="Scan complete"):
            result = api.api_run(body, make_request())

        self.assertTrue(result["ok"])
        self.assertEqual(result["formatted"], "Scan complete")
        run.assert_called_once_with("nmap", "example.com")

    def test_credential_bearing_targets_are_rejected(self):
        self.assertTrue(api._has_embedded_credentials("https://user:pass@example.com"))
        self.assertFalse(api._has_embedded_credentials("https://example.com"))

    def test_session_exists_requires_a_persisted_session(self):
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_table", return_value=Mock(select_match=Mock(return_value=[{"session_id": "id"}]))
        ) as table:
            self.assertTrue(api._session_exists("12345678-1234-1234-1234-123456789012"))
            table.assert_called_once_with("oposite_web_sessions")

        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_table", return_value=Mock(select_match=Mock(return_value=[]))
        ):
            self.assertFalse(api._session_exists("12345678-1234-1234-1234-123456789012"))

    def test_bloodhound_adapter_collects_files_from_its_output_prefix(self):
        from types import SimpleNamespace
        import os

        def fake_run(command, timeout=120, input_text=None):
            prefix = command[command.index("-op") + 1]
            with open(prefix + "_20261219000000_users.json", "w", encoding="utf-8") as output:
                output.write("{}")
            return SimpleNamespace(returncode=0, stdout="collection complete", stderr="")

        with patch.object(bloodhound_adapter, "check_binary", return_value=True), patch.object(
            bloodhound_adapter, "run", side_effect=fake_run
        ):
            result = bloodhound_adapter.scan("auditor:example-password@corp.example.com")

        self.assertTrue(result.ok)
        self.assertTrue(any("users.json" in finding for finding in result.findings))
        self.assertNotIn("example-password", result.target)

    def test_rate_limiter_allows_requests_under_limit(self):
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_rate_limit_hit", return_value=True
        ) as consume:
            result = api._rate_limit_response(
                make_request(), "run", limit=2, window_seconds=60,
                session_id="12345678-1234-1234-1234-123456789012",
            )
        self.assertIsNone(result)
        consume.assert_called_once()

    def test_rate_limiter_rejects_requests_over_limit(self):
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_rate_limit_hit", return_value=False
        ) as consume:
            result = api._rate_limit_response(
                make_request(), "run", limit=2, window_seconds=60,
                session_id="12345678-1234-1234-1234-123456789012",
            )
        self.assertEqual(result.status_code, 429)
        consume.assert_called_once()

    def test_uploaded_workspace_is_written_and_target_is_selected(self):
        import base64
        import tempfile
        from pathlib import Path

        upload = api.WorkspaceFileIn(
            path="project/src/main.py",
            content_base64=base64.b64encode(b"print('hello')").decode("ascii"),
        )
        with tempfile.TemporaryDirectory(prefix="oposite-upload-test-") as root:
            paths, total = write_uploaded_workspace([upload], root)
            target = select_uploaded_target("./project", None, root, paths)
            self.assertEqual(total, len(b"print('hello')"))
            self.assertEqual(Path(target, "src", "main.py").read_bytes(), b"print('hello')")

    def test_uploaded_workspace_rejects_path_traversal(self):
        import base64
        import tempfile

        upload = api.WorkspaceFileIn(
            path="../outside.txt",
            content_base64=base64.b64encode(b"nope").decode("ascii"),
        )
        with tempfile.TemporaryDirectory(prefix="oposite-upload-test-") as root:
            with self.assertRaises(ValueError):
                write_uploaded_workspace([upload], root)

    def test_workspace_path_must_exist_inside_uploaded_tree(self):
        import base64
        import tempfile

        upload = api.WorkspaceFileIn(
            path="main.py",
            content_base64=base64.b64encode(b"print('hello')").decode("ascii"),
        )
        with tempfile.TemporaryDirectory(prefix="oposite-upload-test-") as root:
            paths, _ = write_uploaded_workspace([upload], root)
            with self.assertRaises(ValueError):
                select_uploaded_target(None, "../outside", root, paths)

    def test_rate_limiter_fails_closed_when_storage_fails(self):
        with patch.object(api, "_supabase_configured", True), patch.object(
            api, "_table", side_effect=RuntimeError("database unavailable")
        ):
            result = api._rate_limit_response(
                make_request(), "run", limit=2, window_seconds=60,
                session_id="12345678-1234-1234-1234-123456789012",
            )
        self.assertEqual(result.status_code, 503)

    def test_fallback_parser_ignores_negated_tool_topics(self):
        command = (
            "Run a basic Nmap port scan of scanme.nmap.org only. "
            "Use conservative default timing and only the hostname. "
            "Do not run vulnerability scripts, service/version detection, "
            "OS detection, exploits, brute force, fuzzing, or denial-of-service tests."
        )
        intent = api.parse(command)
        self.assertIsNotNone(intent)
        self.assertEqual(intent.tool, "port_scan")
        self.assertEqual(intent.target, "scanme.nmap.org")
        self.assertEqual(intent.risk, "active")

    def test_positive_brute_force_request_still_resolves(self):
        intent = api.parse("test example.com for weak login")
        self.assertIsNotNone(intent)
        self.assertEqual(intent.tool, "bruteforce_scan")

    def test_fallback_parser_rejects_multiple_positive_tool_intents(self):
        intent = api.parse("scan example.com for open ports and test for sql injection")
        self.assertIsNone(intent)
    def test_target_hostname_cannot_select_a_different_tool(self):
        intent = api.parse("check hydra.example for open ports")
        self.assertIsNotNone(intent)
        self.assertEqual(intent.tool, "port_scan")
        self.assertEqual(intent.target, "hydra.example")

    def test_local_development_origin_is_allowed_by_cors(self):
        from fastapi.testclient import TestClient

        origin = "http://localhost:3000"
        response = TestClient(api.app).options(
            "/api/session",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("access-control-allow-origin"), origin)

    def test_unrelated_cross_origin_preview_is_rejected_by_cors(self):
        from fastapi.testclient import TestClient

        origin = "https://oposite-site-attacker.example"
        response = TestClient(api.app).options(
            "/api/session",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("access-control-allow-origin", response.headers)

    def test_paused_tools_are_blocked_in_parse_and_run_routes(self):
        session_id = "12345678-1234-1234-1234-123456789012"
        for tool in api.PAUSED_TOOLS:
            with self.subTest(tool=tool):
                intent = Mock(
                    tool=tool,
                    target="owned.example",
                    description=f"Run {tool}",
                    risk="passive",
                    extra={},
                )
                preview_body = api.RequestIn(text="paused tool preview")
                with (
                    patch.object(api, "_rate_limit_response", return_value=None),
                    patch.object(api, "parse", return_value=intent),
                    patch.object(api.registry, "is_registered", return_value=True),
                ):
                    preview = api.api_parse(preview_body, make_request())
                self.assertFalse(preview["ok"])
                self.assertTrue(preview["recognized"])
                self.assertIn("paused", preview["message"].lower())

                run_body = api.RunIn(
                    text="paused tool execution",
                    session_id=session_id,
                    permission_confirmed=True,
                )
                with (
                    patch.object(api, "_rate_limit_response", return_value=None),
                    patch.object(api, "_session_exists", return_value=True),
                    patch.object(api, "parse", return_value=intent),
                    patch.object(api.registry, "is_registered", return_value=True),
                    patch.object(api.registry, "run") as run,
                ):
                    result = api.api_run(run_body, make_request())
                self.assertFalse(result["ok"])
                self.assertIn("paused", result["message"].lower())
                run.assert_not_called()

    def test_hosted_parse_marks_local_only_tools(self):
        intent = Mock(
            tool="iam_risk_scan",
            target="owned.example",
            description="Audit AWS IAM privilege risks",
            risk="passive",
            extra={},
        )
        body = api.RequestIn(text="audit local cloud credentials")
        with (
            patch.object(api, "_rate_limit_response", return_value=None),
            patch.object(api, "parse", return_value=intent),
            patch.object(api.registry, "is_registered", return_value=True),
            patch.object(api, "is_non_public_ip_target", return_value=False),
            patch.object(api, "is_protected_target", return_value=False),
            patch.object(api, "_has_embedded_credentials", return_value=False),
            patch.object(api.registry, "binary_for", return_value="cloudsplaining"),
            patch.object(api, "_is_hosted_runtime", return_value=True),
        ):
            result = api.api_parse(body, make_request())
        self.assertTrue(result["ok"])
        self.assertTrue(result["local_only"])

    def test_hosted_local_only_tools_are_blocked_before_install_or_execution(self):
        session_id = "12345678-1234-1234-1234-123456789012"
        intent = Mock(
            tool="iam_risk_scan",
            target="owned.example",
            description="Audit AWS IAM privilege risks",
            risk="passive",
            extra={},
        )
        body = api.RunIn(
            text="audit local cloud credentials",
            session_id=session_id,
            permission_confirmed=True,
        )
        with (
            patch.object(api, "_rate_limit_response", return_value=None),
            patch.object(api, "_session_exists", return_value=True),
            patch.object(api, "parse", return_value=intent),
            patch.object(api.registry, "is_registered", return_value=True),
            patch.object(api, "is_non_public_ip_target", return_value=False),
            patch.object(api, "is_protected_target", return_value=False),
            patch.object(api, "_has_embedded_credentials", return_value=False),
            patch.object(api.registry, "binary_for", return_value="cloudsplaining"),
            patch.object(api, "_is_hosted_runtime", return_value=True),
            patch.object(api.installer, "offer_install") as install,
            patch.object(api.registry, "run") as run,
        ):
            result = api.api_run(body, make_request())
        self.assertFalse(result["ok"])
        self.assertTrue(result["local_only"])
        install.assert_not_called()
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
