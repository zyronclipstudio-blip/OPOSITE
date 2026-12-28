"""Runtime configuration checks for the static Next.js deployment."""

import os
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_RAILWAY_API = "https://oposite-backend-production.up.railway.app"


@unittest.skipUnless(shutil.which("node"), "Node.js is unavailable")
class SiteApiDeploymentConfigTests(unittest.TestCase):
    def _load_api_origin(self, *, vercel=None, configured=None):
        env = os.environ.copy()
        env.pop("VERCEL", None)
        env.pop("NEXT_PUBLIC_API_URL", None)
        if vercel is not None:
            env["VERCEL"] = vercel
        if configured is not None:
            env["NEXT_PUBLIC_API_URL"] = configured

        script = (
            "const config = require('./site/next.config.js');"
            "process.stdout.write(config.env.NEXT_PUBLIC_API_URL);"
        )
        completed = subprocess.run(
            [shutil.which("node"), "-e", script],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return completed.stdout

    def test_vercel_defaults_to_railway_backend(self):
        self.assertEqual(self._load_api_origin(vercel="1"), EXPECTED_RAILWAY_API)

    def test_explicit_api_url_overrides_vercel_default(self):
        self.assertEqual(
            self._load_api_origin(vercel="1", configured="https://api.example.test"),
            "https://api.example.test",
        )

    def test_railway_bundled_site_keeps_same_origin_api(self):
        self.assertEqual(self._load_api_origin(), "")
