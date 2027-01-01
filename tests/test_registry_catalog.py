"""Catalog integrity checks: every advertised tool must resolve to a real adapter and binary."""

import unittest
from unittest.mock import Mock, patch

from engine import registry
from tools_service.check_image_inventory import (
    classify_inventory,
    RUNTIME_ALLOWED_HELP_EXIT_CODES,
    RUNTIME_HELP_PROBES,
)


class RegistryCatalogTests(unittest.TestCase):
    def test_every_registered_tool_has_a_binary(self):
        self.assertEqual(set(registry._REGISTRY), set(registry._BINARY_NAMES))
        self.assertEqual(len(registry._REGISTRY), 156)

    def test_runtime_help_probes_only_reference_registered_binaries(self):
        registered_binaries = {
            binary for binary in registry._BINARY_NAMES.values()
            if isinstance(binary, str) and binary.strip()
        }
        self.assertTrue(RUNTIME_HELP_PROBES)
        self.assertEqual(RUNTIME_ALLOWED_HELP_EXIT_CODES, {"hydra": {255}})
        self.assertEqual(
            set(RUNTIME_HELP_PROBES) - registered_binaries,
            set(),
            "A runtime smoke probe points at a binary no longer in the catalogue.",
        )
        for binary, args in RUNTIME_HELP_PROBES.items():
            with self.subTest(binary=binary):
                self.assertTrue(args)
                self.assertEqual(len(args), 1)
                self.assertIn(args[0], {"--help", "-h", "--version", "-Help"})

    def test_every_registered_tool_has_a_callable_adapter(self):
        for name, handler in registry._REGISTRY.items():
            with self.subTest(tool=name):
                self.assertTrue(callable(handler), f"{name} has no callable adapter")

    def test_binary_backed_and_pure_python_tools_are_explicit(self):
        pure_python = {"exposure_scan", "cert_transparency_scan", "phone_scan"}
        actual_pure_python = {
            name for name, binary in registry._BINARY_NAMES.items()
            if binary is None
        }
        self.assertEqual(actual_pure_python, pure_python)

        for name, binary in registry._BINARY_NAMES.items():
            with self.subTest(tool=name):
                if binary is not None:
                    self.assertIsInstance(binary, str)
                    self.assertTrue(binary.strip())
                    self.assertNotIn(binary, {"standard", "pro", "pro_max"})


    def test_trivy_and_wshawk_are_required_hosted_binaries(self):
        expected = {
            "container_scan": registry.binary_for("container_scan"),
            "websocket_scan": registry.binary_for("websocket_scan"),
        }
        missing = [
            {"tool": tool, "binary": binary}
            for tool, binary in expected.items()
        ]

        classified = classify_inventory(
            expected,
            {"available": {}, "missing": missing},
        )

        self.assertEqual(classified["hosted_expected"], expected)
        self.assertEqual(classified["local_only"], [])
        self.assertEqual(classified["unexpected"], missing)

    def test_deferred_tools_are_not_reported_as_hosted_missing(self):
        expected = {
            "metadata_scan": registry.binary_for("metadata_scan"),
            "proto_pollution_scan": registry.binary_for("proto_pollution_scan"),
        }
        missing = [
            {"tool": tool, "binary": binary}
            for tool, binary in expected.items()
        ]
        classified = classify_inventory(expected, {"available": {}, "missing": missing})
        self.assertEqual(classified["hosted_expected"], {})
        self.assertEqual(classified["unexpected"], [])
        self.assertEqual(
            {item["tool"] for item in classified["deferred"]},
            set(expected),
        )

    def test_paused_tools_cannot_execute_through_the_registry(self):
        for tool in (
            "phone_scan",
            "default_creds_scan",
            "metadata_scan",
            "proto_pollution_scan",
        ):
            handler = Mock()
            with self.subTest(tool=tool), patch.dict(registry._REGISTRY, {tool: handler}):
                result = registry.run(tool, "owned.example")
                self.assertFalse(result.ok)
                self.assertIn("paused", result.error.lower())
                handler.assert_not_called()

    def test_active_catalogue_excludes_defensive_and_unverified_tools(self):
        visible = set(registry.list_registered())
        self.assertEqual(len(visible), 60)
        self.assertTrue(visible)
        self.assertTrue(visible.isdisjoint(registry._PAUSED_TOOLS))
        self.assertTrue(visible.issubset(registry._REGISTRY))
        self.assertTrue({
            "secret_scan", "tls_scan", "quick_tls_scan", "cert_scan",
            "ssl_grade_scan", "dnssec_scan", "security_grade_scan",
            "headers_scan", "dependency_scan", "python_code_scan",
            "go_code_scan", "node_code_scan", "ruby_code_scan", "code_scan",
            "container_scan", "docker_host_scan", "k8s_compliance_scan",
            "cloud_config_scan", "iam_risk_scan", "iac_scan",
        }.issubset(registry._PAUSED_TOOLS))

    def test_hidden_tools_are_blocked_even_when_called_directly(self):
        for tool in registry._PAUSED_TOOLS:
            handler = Mock()
            with self.subTest(tool=tool), patch.dict(registry._REGISTRY, {tool: handler}):
                result = registry.run(tool, "owned.example")
                self.assertFalse(result.ok)
                self.assertIn("paused", result.error.lower())
                handler.assert_not_called()

    def test_all_explicit_tiers_are_supported(self):
        for name, tier in registry._TIERS.items():
            with self.subTest(tool=name):
                self.assertIn(name, registry._REGISTRY)
                self.assertIn(tier, {"standard", "pro", "pro_max"})

        counts = {
            tier: sum(1 for name in registry._REGISTRY if registry.tier_for(name) == tier)
            for tier in ("standard", "pro", "pro_max")
        }
        self.assertEqual(counts, {"standard": 106, "pro": 50, "pro_max": 0})


    def test_worker_placement_is_separate_from_customer_pricing_tier(self):
        self.assertEqual(registry.tier_for("username_scan"), "standard")
        self.assertEqual(registry.worker_tier_for("username_scan"), "pro")
        self.assertEqual(registry.tier_for("dom_webapp_scan"), "standard")
        self.assertEqual(registry.worker_tier_for("dom_webapp_scan"), "pro")
        # PR #59 additions retain their configured product-tier worker default.
        self.assertEqual(registry.worker_tier_for("adcs_scan"), registry.tier_for("adcs_scan"))
        self.assertEqual(set(registry._WORKER_TIERS), set(registry._REGISTRY))



if __name__ == "__main__":
    unittest.main()
