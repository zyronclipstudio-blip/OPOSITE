"""Regression tests for complete, unambiguous English topic matching."""

import unittest
from pathlib import Path

from parser.dictionary import parse
from parser.topics import find_tool_in_text, resolve_topic


ROOT = Path(__file__).resolve().parents[1]


class TopicMatchingTests(unittest.TestCase):
    def test_unrelated_words_do_not_trigger_help_or_tools(self):
        for phrase in ("help panel", "this is portable", "portsomething"):
            with self.subTest(phrase=phrase):
                self.assertIsNone(resolve_topic(phrase))
                self.assertIsNone(find_tool_in_text(phrase))

    def test_negated_topic_is_not_selected(self):
        self.assertIsNone(find_tool_in_text("do not run sql injection"))

    def test_conflicting_topics_are_not_guessed(self):
        self.assertIsNone(find_tool_in_text("sql injection and xss"))

    def test_contrastive_positive_topic_is_selected(self):
        self.assertEqual(
            find_tool_in_text("do not run sql injection, but use xss instead"),
            "xss_scan",
        )

    def test_terminal_input_never_auto_opens_tool_help(self):
        source = (ROOT / "site" / "pages" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("findToolHelpRequest", source)
        self.assertNotIn("Opening help for ", source)

    def test_browser_route_is_informational_and_does_not_run_commands(self):
        source = (ROOT / "site" / "pages" / "app.js").read_text(encoding="utf-8")
        self.assertIn("The browser workspace has been retired.", source)
        self.assertIn('href="/download"', source)
        self.assertNotIn("runIntent(", source)
        self.assertNotIn("API_BASE", source)
        self.assertNotIn("fetch(", source)


    def test_all_new_cloudfox_pro_phrases_resolve(self):
        cases = {
            "enumerate aws buckets using profile audit-readonly": "aws_buckets_scan",
            "enumerate aws codebuild using profile audit-readonly": "aws_codebuild_scan",
            "enumerate aws databases using profile audit-readonly": "aws_databases_scan",
            "enumerate aws ecs tasks using profile audit-readonly": "aws_ecs_tasks_scan",
            "enumerate aws elastic network interfaces using profile audit-readonly": "aws_elastic_network_interfaces_scan",
            "enumerate aws filesystems using profile audit-readonly": "aws_filesystems_scan",
            "enumerate aws instances using profile audit-readonly": "aws_instances_scan",
            "enumerate aws inventory using profile audit-readonly": "aws_inventory_scan",
            "enumerate aws lambda using profile audit-readonly": "aws_lambda_scan",
            "enumerate aws outbound assumed roles using profile audit-readonly": "aws_outbound_assumed_roles_scan",
            "enumerate aws ram using profile audit-readonly": "aws_ram_scan",
            "enumerate aws route53 using profile audit-readonly": "aws_route53_scan",
            "enumerate aws tags using profile audit-readonly": "aws_tags_scan",
            "enumerate aws workloads using profile audit-readonly": "aws_workloads_scan",
            "enumerate aws ds using profile audit-readonly": "aws_ds_scan",
            "enumerate aws sns using profile audit-readonly": "aws_sns_scan",
            "enumerate aws sqs using profile audit-readonly": "aws_sqs_scan",
            "enumerate aws secrets using profile audit-readonly": "aws_secrets_scan",
            "enumerate aws cape using profile audit-readonly": "aws_cape_scan",
            "enumerate aws pmapper using profile audit-readonly": "aws_pmapper_scan",
        }
        for phrase, expected in cases.items():
            with self.subTest(phrase=phrase):
                self.assertEqual(find_tool_in_text(phrase), expected)

    def test_objection_android_runtime_phrase_resolves(self):
        self.assertEqual(find_tool_in_text("run Objection activity listing for com.example.app"), "android_runtime_enum_scan")
        intent = parse("run Objection activity listing for com.example.app")
        self.assertEqual((intent.tool, intent.target, intent.risk), ("android_runtime_enum_scan", "com.example.app", "active"))
        self.assertEqual(find_tool_in_text("enumerate runtime activities with Objection for com.example.app"), "android_runtime_enum_scan")

    def test_specific_topic_wins_over_nested_generic_topic(self):
        cases = {
            "find writable Active Directory objects on dc01.example.internal": "ad_writable_scan",
            "enumerate Active Directory trusts on dc01.example.internal": "ad_trusts_scan",
            "find vulnerable certificate templates on dc01.example.internal": "adcs_scan",
            "collect SCCM attack paths for example.internal": "sccm_attack_path_scan",
        }
        for phrase, expected in cases.items():
            with self.subTest(phrase=phrase):
                self.assertEqual(resolve_topic(phrase), expected)

    def test_complete_topic_still_resolves(self):
        self.assertEqual(resolve_topic("sql injection"), "sqli_scan")
        self.assertEqual(find_tool_in_text("please check for sql injection"), "sqli_scan")


if __name__ == "__main__":
    unittest.main()
