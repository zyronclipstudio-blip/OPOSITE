"""Regression tests for OPOSITE's local-only website/backend boundary."""

import asyncio
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import httpx

from starlette.requests import Request
from starlette.responses import JSONResponse

from backend import main as api


def make_request(path="/api/license/verify"):
    return Request({
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": [],
        "client": ("203.0.113.5", 12345),
        "server": ("oposite.test", 443),
    })


class BackendLocalOnlyTests(unittest.TestCase):
    def test_health_reports_local_kali_execution_without_configuration_leaks(self):
        with patch.object(api, "_supabase_configured", True):
            result = api.health()
        self.assertTrue(result["ok"])
        self.assertEqual(result["scanner_execution"], "local_kali_only")
        self.assertNotIn("supabase_configured", result)

    def test_http_responses_include_security_headers_and_api_no_store(self):
        async def request_health():
            transport = httpx.ASGITransport(app=api.app)
            async with httpx.AsyncClient(transport=transport, base_url="https://oposite.test") as client:
                return await client.get("/api/health")

        response = asyncio.run(request_health())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("cache-control"), "no-store")
        self.assertEqual(response.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(response.headers.get("x-frame-options"), "DENY")
        self.assertEqual(response.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(response.headers.get("permissions-policy"), "camera=(), microphone=(), geolocation=()")
        self.assertEqual(response.headers.get("content-security-policy"),
                         "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; upgrade-insecure-requests")
        self.assertEqual(response.headers.get("strict-transport-security"), "max-age=31536000")

    def test_old_catalog_endpoint_is_gone_and_does_not_list_legacy_tools(self):
        result = api.api_catalog()
        self.assertIsInstance(result, JSONResponse)
        self.assertEqual(result.status_code, 410)
        self.assertIn(b"Kali Linux", result.body)

    def test_old_parse_and_run_endpoints_cannot_execute(self):
        for handler in (api.api_parse, api.api_run):
            with self.subTest(handler=handler.__name__):
                result = handler()
                self.assertEqual(result.status_code, 410)
                self.assertIn(b"no longer parses or executes security scans", result.body)

    def test_old_web_session_and_authorization_endpoints_are_gone(self):
        for handler in (api.api_session, api.api_authorize, api.api_verify):
            with self.subTest(handler=handler.__name__):
                result = handler()
                self.assertEqual(result.status_code, 410)

    def test_backend_has_no_legacy_scanner_imports(self):
        from pathlib import Path
        source = (Path(__file__).resolve().parents[1] / "backend" / "main.py").read_text(encoding="utf-8")
        for token in ("engine.registry", "engine.installer", "engine.adapters", "registry.run("):
            with self.subTest(token=token):
                self.assertNotIn(token, source)

    def test_active_pro_license_key_verifies_without_returning_private_fields(self):
        body = api.LicenseVerifyIn(license_key="oposite-test-license")
        fake = SimpleNamespace(select_match=lambda **_kwargs: [{"tier": "pro", "active": True, "user_id": "private"}])
        with (
            patch.object(api, "_supabase_configured", True),
            patch.object(api, "_rate_limit_response", return_value=None),
            patch.object(api, "_table", return_value=fake),
        ):
            result = api.api_license_verify(body, make_request())
        self.assertEqual(result, {"valid": True, "tier": "pro"})
        self.assertNotIn("user_id", result)

    def test_license_key_filter_syntax_is_rejected_before_database_access(self):
        body = api.LicenseVerifyIn(license_key="oposite-test,active.eq.true")
        with patch.object(api, "_rate_limit_response") as rate_limit, patch.object(api, "_table") as table:
            result = api.api_license_verify(body, make_request())
        self.assertFalse(result["valid"])
        rate_limit.assert_not_called()
        table.assert_not_called()

    def test_pro_max_license_is_rejected_until_that_tier_is_released(self):
        body = api.LicenseVerifyIn(license_key="oposite-pro-max-license")
        fake = SimpleNamespace(select_match=lambda **_kwargs: [{"tier": "pro_max", "active": True}])
        with (
            patch.object(api, "_supabase_configured", True),
            patch.object(api, "_rate_limit_response", return_value=None),
            patch.object(api, "_table", return_value=fake),
        ):
            result = api.api_license_verify(body, make_request())
        self.assertFalse(result["valid"])
        self.assertIn("isn't valid for a paid tier", result["reason"])

    def test_unknown_or_inactive_pro_license_is_rejected(self):
        for rows in ([], [{"tier": "pro", "active": False}]):
            body = api.LicenseVerifyIn(license_key="unknown")
            fake = SimpleNamespace(select_match=lambda **_kwargs: rows)
            with (
                patch.object(api, "_supabase_configured", True),
                patch.object(api, "_rate_limit_response", return_value=None),
                patch.object(api, "_table", return_value=fake),
            ):
                result = api.api_license_verify(body, make_request())
            self.assertFalse(result["valid"])

    def test_license_verification_fails_closed_when_rate_limit_storage_is_unavailable(self):
        body = api.LicenseVerifyIn(license_key="valid-looking")
        with patch.object(api, "_rate_limit_response", return_value=JSONResponse(status_code=503, content={})):
            result = api.api_license_verify(body, make_request())
        self.assertEqual(result.status_code, 503)

    def test_railway_public_edge_ip_is_used_only_for_the_configured_public_host(self):
        request = Request({
            "type": "http", "http_version": "1.1", "method": "POST",
            "scheme": "https", "path": "/api/license/verify",
            "raw_path": b"/api/license/verify", "query_string": b"",
            "headers": [(b"host", b"oposite-production-390b0051.up.railway.app"),
                        (b"x-real-ip", b"198.51.100.44")],
            "client": ("100.64.0.10", 12345), "server": ("oposite.test", 443),
        })
        with patch.dict("os.environ", {"RAILWAY_PUBLIC_DOMAIN": "oposite-production-390b0051.up.railway.app"}):
            self.assertEqual(api._client_ip(request), "198.51.100.44")

    def test_railway_real_ip_header_is_ignored_for_other_hosts_or_invalid_values(self):
        request = Request({
            "type": "http", "http_version": "1.1", "method": "POST",
            "scheme": "https", "path": "/api/license/verify",
            "raw_path": b"/api/license/verify", "query_string": b"",
            "headers": [(b"host", b"localhost:8080"), (b"x-real-ip", b"198.51.100.44")],
            "client": ("127.0.0.1", 12345), "server": ("localhost", 8080),
        })
        with patch.dict("os.environ", {"RAILWAY_PUBLIC_DOMAIN": "oposite-production-390b0051.up.railway.app"}):
            self.assertEqual(api._client_ip(request), "127.0.0.1")

        invalid = Request({
            "type": "http", "http_version": "1.1", "method": "POST",
            "scheme": "https", "path": "/api/license/verify",
            "raw_path": b"/api/license/verify", "query_string": b"",
            "headers": [(b"host", b"oposite-production-390b0051.up.railway.app"),
                        (b"x-real-ip", b"198.51.100.44, 203.0.113.9")],
            "client": ("100.64.0.10", 12345), "server": ("oposite.test", 443),
        })
        with patch.dict("os.environ", {"RAILWAY_PUBLIC_DOMAIN": "oposite-production-390b0051.up.railway.app"}):
            self.assertEqual(api._client_ip(invalid), "100.64.0.10")

    def test_rate_limiter_fails_closed_when_storage_is_not_configured(self):
        with patch.object(api, "_supabase_configured", False):
            result = api._rate_limit_response(make_request(), "test", 3, 60)
        self.assertEqual(result.status_code, 503)

    def test_rate_limit_rpc_uses_service_role_and_validates_boolean_result(self):
        fake_response = SimpleNamespace(raise_for_status=lambda: None, json=lambda: True)
        with (
            patch.object(api, "_SUPABASE_URL", "https://db.example.test"),
            patch.object(api, "_SUPABASE_KEY", "server-only-service-key"),
            patch.object(api.httpx, "post", return_value=fake_response) as post,
        ):
            self.assertTrue(api._rate_limit_hit("oposite:test:abc", 3, 60))
        args, kwargs = post.call_args
        self.assertEqual(args[0], "https://db.example.test/rest/v1/rpc/oposite_rate_limit_hit")
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer server-only-service-key")
        self.assertEqual(kwargs["json"], {"p_key": "oposite:test:abc", "p_max": 3, "p_window_seconds": 60})

        bad_response = SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"allowed": True})
        with (
            patch.object(api, "_SUPABASE_URL", "https://db.example.test"),
            patch.object(api, "_SUPABASE_KEY", "server-only-service-key"),
            patch.object(api.httpx, "post", return_value=bad_response),
        ):
            with self.assertRaisesRegex(RuntimeError, "invalid rate-limit result"):
                api._rate_limit_hit("oposite:test:abc", 3, 60)

    def test_backend_has_no_remote_mcp_or_oauth_routes(self):
        paths = {getattr(route, "path", "") for route in api.app.routes}
        self.assertFalse(any(path.startswith("/auth/") or path.startswith("/mcp") for path in paths))


if __name__ == "__main__":
    unittest.main()
