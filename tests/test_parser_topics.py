"""Regression tests for topic ownership and DNS topic routing."""

import unittest

from parser.topics import TOPIC_TO_TOOL, resolve_topic


class TopicRoutingTests(unittest.TestCase):
    def test_dns_records_remains_owned_by_dns_scan(self):
        self.assertEqual(TOPIC_TO_TOOL["dns records"], "dns_scan")
        self.assertEqual(resolve_topic("dns records"), "dns_scan")

    def test_dns_toolkit_aliases_remain_owned_by_dns_toolkit(self):
        self.assertEqual(resolve_topic("dnsx"), "dns_toolkit_scan")
        self.assertEqual(resolve_topic("dns toolkit"), "dns_toolkit_scan")


if __name__ == "__main__":
    unittest.main()
