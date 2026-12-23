"""Regression tests for complete, unambiguous English topic matching."""

import unittest

from parser.topics import find_tool_in_text, resolve_topic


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
        from pathlib import Path
        source = (
            Path(__file__).resolve().parents[1] / "site" / "pages" / "app.js"
        ).read_text(encoding="utf-8")
        self.assertNotIn("findToolHelpRequest", source)
        self.assertNotIn("Opening help for ", source)

    def test_browser_workspace_is_retired_and_cannot_submit_runs(self):
        from pathlib import Path
        source = (
            Path(__file__).resolve().parents[1] / "site" / "pages" / "app.js"
        ).read_text(encoding="utf-8").lower()
        self.assertIn("browserworkspaceunavailable", source)
        self.assertIn("browser terminal is no longer available", source)
        self.assertNotIn("fetch(", source)
        self.assertNotIn("runintent(", source)
        self.assertNotIn("/api/run", source)

    def test_complete_topic_still_resolves(self):
        self.assertEqual(resolve_topic("sql injection"), "sqli_scan")
        self.assertEqual(find_tool_in_text("please check for sql injection"), "sqli_scan")


if __name__ == "__main__":
    unittest.main()
