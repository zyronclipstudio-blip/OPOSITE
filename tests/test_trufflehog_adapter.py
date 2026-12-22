"""TruffleHog result handling must not return raw secret material."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from engine.adapters import trufflehog_adapter

class TruffleHogAdapterTests(unittest.TestCase):
    def test_json_findings_are_summarized_without_returning_secret_values(self):
        secret = "ghp_example_secret_value"
        payload = {"DetectorName": "GitHub", "Verified": True, "Raw": secret, "SourceMetadata": {"Data": {"Filesystem": {"file": "config.py"}}}}
        process = SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")
        with patch.object(trufflehog_adapter, "check_binary", return_value=True), patch.object(trufflehog_adapter, "run", return_value=process) as run:
            result = trufflehog_adapter.scan("./repo")
        self.assertTrue(result.ok)
        self.assertIn("GitHub", str(result.findings))
        self.assertNotIn(secret, result.raw_output)
        self.assertNotIn(secret, str(result.findings))
        self.assertIn("withheld", result.raw_output)
        self.assertIn("--json", run.call_args.args[0])

if __name__ == "__main__":
    unittest.main()
