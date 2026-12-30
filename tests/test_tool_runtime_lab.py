"""Regression tests for the isolated tool-runtime lab manifest and coverage."""
import unittest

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

    def test_each_case_invokes_the_registry_binary(self):
        manifest = load_manifest()
        binaries, _ = registry_inventory()
        for case in manifest["cases"]:
            with self.subTest(case=case["id"]):
                self.assertEqual(case["binary"], binaries[case["tool"]])
                self.assertEqual(case["command"][0], case["binary"])

    def test_a_case_cannot_be_repointed_at_an_external_target(self):
        manifest = load_manifest()
        manifest["cases"][0]["command"][-1] = "example.com"
        with self.assertRaisesRegex(ValueError, "lab alias"):
            validate_manifest(manifest)

    def test_binary_mismatch_is_rejected(self):
        manifest = load_manifest()
        manifest["cases"][0]["binary"] = "curl"
        manifest["cases"][0]["command"][0] = "curl"
        with self.assertRaisesRegex(ValueError, "Binary mismatch"):
            validate_manifest(manifest)


if __name__ == "__main__":
    unittest.main()
