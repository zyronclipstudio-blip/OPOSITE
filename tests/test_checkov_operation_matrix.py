"""Parser and adapter coverage for 50 Checkov framework profiles."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import checkov_adapter


class CheckovOperationMatrixTests(unittest.TestCase):
    def test_14_frameworks_and_36_combinations(self):
        frameworks = [
            ("terraform", "terraform"),
            ("terraform plan", "terraform_plan"),
            ("cloudformation", "cloudformation"),
            ("kubernetes", "kubernetes"),
            ("dockerfile", "dockerfile"),
            ("helm", "helm"),
            ("serverless", "serverless"),
            ("openapi", "openapi"),
            ("secrets", "secrets"),
            ("arm", "arm"),
            ("bicep", "bicep"),
            ("argo workflows", "argo_workflows"),
            ("github actions", "github_actions"),
            ("gitlab ci", "gitlab_ci"),
        ]
        cases = [
            (
                f"check my infrastructure code at ./infra for {phrase}",
                [key],
            )
            for phrase, key in frameworks
        ]
        pair_count = 0
        for left in range(len(frameworks)):
            for right in range(left + 1, len(frameworks)):
                if pair_count >= 36:
                    break
                a_phrase, a_key = frameworks[left]
                b_phrase, b_key = frameworks[right]
                cases.append((
                    f"check my infrastructure code at ./infra for {a_phrase} and {b_phrase}",
                    [a_key, b_key],
                ))
                pair_count += 1
            if pair_count >= 36:
                break

        seen = set()
        for command, expected in cases:
            with self.subTest(command=command):
                intent = parse(command)
                self.assertIsNotNone(intent, command)
                self.assertEqual(intent.tool, "iac_scan")
                self.assertEqual(intent.extra, {"frameworks": expected})

                fake_process = SimpleNamespace(
                    returncode=0,
                    stdout=json.dumps({"results": {"failed_checks": []}}),
                    stderr="",
                )
                with patch.object(checkov_adapter, "check_binary", return_value=True), patch.object(
                    checkov_adapter.os.path, "exists", return_value=True
                ), patch.object(checkov_adapter, "run", return_value=fake_process) as run_tool:
                    result = checkov_adapter.scan("./infra", options=intent.extra)

                self.assertTrue(result.ok, command)
                argv = run_tool.call_args.args[0]
                self.assertEqual(argv[argv.index("--framework") + 1:argv.index("-o")], expected)
                self.assertIn("./infra", argv)
                seen.add(tuple(expected))

        self.assertEqual(len(cases), 50)
        self.assertEqual(len(seen), 50)


if __name__ == "__main__":
    unittest.main()
