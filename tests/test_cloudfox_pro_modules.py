"""Contract tests for the 20 additional read-only CloudFox Pro modules."""
import unittest
from unittest.mock import ANY, patch

from engine.adapters import cloudfox_adapter

MODULES = ["buckets","codebuild","databases","ecs-tasks","elastic-network-interfaces","filesystems","instances","inventory","lambda","outbound-assumed-roles","ram","route53","tags","workloads","ds","sns","sqs","secrets","cape","pmapper"]

class CloudFoxProModuleTests(unittest.TestCase):
    def test_each_module_uses_the_expected_cloudfox_subcommand(self):
        for module in MODULES:
            function = getattr(cloudfox_adapter, "scan_" + module.replace("-", "_"))
            with self.subTest(module=module), patch.object(cloudfox_adapter, "_scan_module") as runner:
                result = function("audit-readonly")
                runner.assert_called_once_with("audit-readonly", module, ANY)
                self.assertIs(result, runner.return_value)

    def test_invalid_profile_is_rejected_before_process_launch(self):
        with patch.object(cloudfox_adapter, "check_binary") as binary, patch.object(cloudfox_adapter, "run") as process:
            result = cloudfox_adapter.scan_buckets("../bad-profile")
        self.assertFalse(result.ok)
        self.assertIn("valid local AWS CLI profile", result.error)
        binary.assert_not_called()
        process.assert_not_called()

if __name__ == "__main__":
    unittest.main()
