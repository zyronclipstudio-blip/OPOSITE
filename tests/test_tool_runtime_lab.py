"""Regression tests for the isolated tool-runtime lab manifest and coverage."""
import tempfile
import unittest
from pathlib import Path

from scripts.run_tool_runtime_lab import load_manifest, registry_inventory, validate_manifest


class ToolRuntimeLabManifestTests(unittest.TestCase):
    def test_manifest_is_valid_against_the_real_registry(self):
        manifest = load_manifest()
        coverage = validate_manifest(manifest)
        self.assertEqual(
            coverage["tested_tools"],
            {case["tool"] for case in manifest["cases"]},
        )
        self.assertTrue(coverage["tested_tools"].issubset(coverage["registered_tools"]))

    def test_every_registered_tool_is_accounted_for_as_tested_or_pending(self):
        coverage = validate_manifest(load_manifest())
        registered = set(coverage["registered_tools"])
        self.assertEqual(registered, coverage["tested_tools"] | coverage["pending_tools"])
        self.assertFalse(coverage["tested_tools"] & coverage["pending_tools"])

    def test_paused_tools_are_never_claimed_as_verified(self):
        coverage = validate_manifest(load_manifest())
        self.assertFalse(coverage["paused_tools"] & coverage["tested_tools"])

    def test_new_registry_tools_cannot_be_silently_untracked(self):
        manifest = load_manifest()
        registry_text = """
_REGISTRY = {"port_scan": None, "tech_scan": None, "probe_scan": None, "future_tool": None}
_BINARY_NAMES = {"port_scan": "nmap", "tech_scan": "whatweb", "probe_scan": "httpx", "future_tool": "future-tool"}
_PAUSED_TOOLS = set()
"""
        with tempfile.TemporaryDirectory() as temp_dir:
            registry_path = Path(temp_dir) / "registry.py"
            registry_path.write_text(registry_text, encoding="utf-8")
            manifest["unverified_tools"] = ["future_tool"]
            validate_manifest(manifest, registry_path)
            manifest["unverified_tools"] = []
            with self.assertRaisesRegex(ValueError, "coverage mismatch"):
                validate_manifest(manifest, registry_path)

    def test_each_case_invokes_the_registry_binary(self):
        manifest = load_manifest()
        binaries, _ = registry_inventory()
        for case in manifest["cases"]:
            with self.subTest(case=case["id"]):
                self.assertEqual(case["binary"], binaries[case["tool"]])
                self.assertEqual(case["command"][0], case["binary"])

    def test_a_case_cannot_be_repointed_at_an_external_target(self):
        manifest = load_manifest()
        manifest["cases"][1]["command"].append("example.com")
        with self.assertRaisesRegex(ValueError, "non-lab network destination"):
            validate_manifest(manifest)

    def test_binary_mismatch_is_rejected(self):
        manifest = load_manifest()
        manifest["cases"][0]["binary"] = "curl"
        manifest["cases"][0]["command"][0] = "curl"
        with self.assertRaisesRegex(ValueError, "Binary mismatch"):
            validate_manifest(manifest)


if __name__ == "__main__":
    unittest.main()
