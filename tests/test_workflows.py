"""Tests for OPOSITE's local Smart Workflow Engine."""

import unittest
from types import SimpleNamespace

from engine.workflows import recommend_next_steps
from parser.dictionary import parse


class SmartWorkflowTests(unittest.TestCase):
    def _result(self, *, ok=True, findings=None, target="owned.example"):
        return SimpleNamespace(
            ok=ok,
            findings=[{"name": "test finding"}] if findings is None else findings,
            target=target,
        )

    def test_successful_result_recommends_a_parseable_next_command(self):
        actions = recommend_next_steps("port_scan", "owned.example", self._result())
        self.assertTrue(actions)
        self.assertEqual(actions[0].tool, "tech_scan")
        parsed = parse(actions[0].command)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.tool, actions[0].tool)
        self.assertEqual(parsed.target, "owned.example")

    def test_original_target_is_carried_into_the_recommendation(self):
        target = "https://owned.example"
        actions = recommend_next_steps("port_scan", target, self._result(target=target))
        self.assertTrue(actions)
        self.assertIn(target, actions[0].command)
        self.assertEqual(parse(actions[0].command).target, target)

    def test_failed_or_clean_results_do_not_create_busywork(self):
        self.assertEqual(recommend_next_steps("port_scan", "owned.example", self._result(ok=False)), ())
        self.assertEqual(recommend_next_steps("port_scan", "owned.example", self._result(findings=[])), ())

    def test_unmapped_tools_do_not_receive_guessed_recommendations(self):
        self.assertEqual(recommend_next_steps("unknown_tool", "owned.example", self._result()), ())

    def test_every_displayed_command_resolves_to_its_recommended_tool(self):
        for source_tool in (
            "port_scan", "fast_port_scan", "subdomain_scan", "deep_subdomain_scan",
            "probe_scan", "tech_scan", "directory_scan", "crawl_scan", "tls_scan",
        ):
            actions = recommend_next_steps(source_tool, "owned.example", self._result())
            for action in actions:
                with self.subTest(source_tool=source_tool, action=action.tool):
                    parsed = parse(action.command)
                    self.assertIsNotNone(parsed)
                    self.assertEqual(parsed.tool, action.tool)
                    self.assertEqual(parsed.target, "owned.example")


if __name__ == "__main__":
    unittest.main()
