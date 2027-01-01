"""Deployment configuration checks for the single-origin Railway site."""

import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("node"), "Node.js is unavailable")
class SiteApiDeploymentConfigTests(unittest.TestCase):
    def _load_next_config(self):
        env = os.environ.copy()
        env["NEXT_PUBLIC_API_URL"] = "https://ignored.example.test"
        script = (
            "const config = require('./site/next.config.js');"
            "process.stdout.write(JSON.stringify(config));"
        )
        completed = subprocess.run(
            [shutil.which("node"), "-e", script],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(completed.stdout)

    def test_site_is_a_static_export_for_the_railway_backend(self):
        config = self._load_next_config()
        self.assertEqual(config["output"], "export")
        self.assertTrue(config["trailingSlash"])
        self.assertNotIn("env", config)

    def test_frontend_uses_same_origin_api_paths(self):
        homepage = (ROOT / "site" / "pages" / "index.js").read_text(encoding="utf-8")
        integrations = (ROOT / "site" / "pages" / "integrations.js").read_text(encoding="utf-8")
        self.assertNotIn("/api/catalog", homepage)
        self.assertIn("The catalogue lives on your PC", homepage)
        self.assertNotIn("process.env.NEXT_PUBLIC_API_URL", homepage + integrations)
        self.assertIn("local MCP server", integrations)
        self.assertNotIn("/api/mcp/status", integrations)

    def test_homepage_marks_malformed_catalogue_payloads_as_errors(self):
        homepage = (ROOT / "site" / "pages" / "index.js").read_text(encoding="utf-8")
        self.assertNotIn("/api/catalog", homepage)
        self.assertIn("The catalogue lives on your PC", homepage)
        self.assertIn("never publishes guessed package counts", homepage)

    def test_desktop_unlock_does_not_use_the_retired_vercel_route(self):
        tools_panel = (ROOT / "gui" / "tools_panel.py").read_text(encoding="utf-8")
        kali_catalog = (ROOT / "gui" / "kali_catalog_window.py").read_text(encoding="utf-8")
        self.assertNotIn("oposite-site.vercel.app/upgrade", tools_panel)
        self.assertIn('"Tier access required"', kali_catalog)
        self.assertIn("theme.get_unlocked_tiers()", kali_catalog)

    def test_desktop_licence_verification_uses_the_railway_api(self):
        expected_origin = "https://oposite-production-390b0051.up.railway.app"
        licensing = (ROOT / "gui" / "licensing.py").read_text(encoding="utf-8")
        self.assertIn(f'_SITE_ORIGIN = "{expected_origin}"', licensing)
        self.assertIn('"/api/license/verify"', licensing)
        self.assertNotIn("vercel.app", licensing.lower())

    def test_published_railway_origin_matches_the_desktop_download_link(self):
        expected_origin = "https://oposite-production-390b0051.up.railway.app"
        desktop = (ROOT / "gui" / "oposite_gui.py").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(f'_DOWNLOAD_PAGE = "{expected_origin}/download/"', desktop)
        self.assertIn(f"{expected_origin}/download/", readme)

    def test_backend_requirements_exclude_local_mcp_runtime(self):
        root_requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        backend_requirements = (ROOT / "backend" / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("mcp==", root_requirements)
        self.assertNotIn("mcp==", backend_requirements)
        self.assertNotIn("PyJWT", backend_requirements)
        for package in ("fastapi==", "pydantic==", "httpx==", "uvicorn"):
            self.assertIn(package, backend_requirements)
