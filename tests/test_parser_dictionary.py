"""Regression tests for explicit TLS certificate phrases and help examples."""

import unittest
from pathlib import Path

from parser.dictionary import list_supported_phrases, parse


class TLSCertificatePhraseTests(unittest.TestCase):
    def test_tls_certificate_phrases_map_to_certificate_scanner(self):
        for phrase in (
            "check tls certificate for example.com",
            "check ssl certificate for example.com",
        ):
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertIsNotNone(intent)
                self.assertEqual(intent.tool, "cert_scan")
                self.assertEqual(intent.target, "example.com")

    def test_whois_lookup_phrase_maps_to_passive_whois_scanner(self):
        intent = parse("whois lookup for example.com")
        self.assertIsNotNone(intent)
        self.assertEqual(intent.tool, "whois_scan")
        self.assertEqual(intent.target, "example.com")
        self.assertEqual(intent.risk, "passive")

    def test_terminal_commands_are_not_redirected_to_help(self):
        app_source = (
            Path(__file__).resolve().parents[1] / "site" / "pages" / "app.js"
        ).read_text(encoding="utf-8")
        self.assertNotIn("findToolHelpRequest", app_source)
        self.assertNotIn("Opening help for ", app_source)

    def test_run_help_is_not_a_tool_command(self):
        for phrase in ("run help", "help", "run help for example.com"):
            with self.subTest(phrase=phrase):
                self.assertIsNone(parse(phrase))

    def test_terminal_preview_cancels_stale_parse_responses(self):
        app_source = (
            Path(__file__).resolve().parents[1] / "site" / "pages" / "app.js"
        ).read_text(encoding="utf-8")
        preview_start = app_source.index("// Inline hint while typing")
        preview_end = app_source.index("async function runIntent", preview_start)
        preview_source = app_source[preview_start:preview_end]
        self.assertIn("new AbortController()", preview_source)
        self.assertIn("signal: controller.signal", preview_source)
        self.assertIn("controller.abort()", preview_source)
        self.assertIn("if (controller.signal.aborted) return;", preview_source)

    def test_terminal_shows_legacy_backend_error_field(self):
        app_source = (
            Path(__file__).resolve().parents[1] / "site" / "pages" / "app.js"
        ).read_text(encoding="utf-8")
        self.assertIn("data.message || data.error ||", app_source)

    def test_service_worker_does_not_cache_html_navigation(self):
        worker_source = (
            Path(__file__).resolve().parents[1] / "site" / "public" / "sw.js"
        ).read_text(encoding="utf-8")
        self.assertIn('const CACHE_NAME = "oposite-shell-v2";', worker_source)
        self.assertIn('event.request.mode === "navigate"', worker_source)
        self.assertNotIn('const CACHE_NAME = "oposite-shell-v1";', worker_source)

    def test_newly_exposed_tool_examples_reach_their_registered_adapters(self):
        expected = {
            "find archived urls for example.com from all sources": "archive_url_scan",
            "run a second spider on example.com": "spider_scan",
            "look up all dns records for example.com": "dns_toolkit_scan",
            "test example.com for a waf bypass": "waf_bypass_scan",
            "scan example.com for prototype pollution": "proto_pollution_scan",
        }
        for phrase, tool in expected.items():
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertIsNotNone(intent)
                self.assertEqual(intent.tool, tool)

    def test_web_catalog_only_advertises_tools_with_safe_input_flows(self):
        site_root = Path(__file__).resolve().parents[1] / "site" / "pages"
        sources = [
            (site_root / "app.js").read_text(encoding="utf-8"),
            (site_root / "index.js").read_text(encoding="utf-8"),
        ]
        for source in sources:
            for label in (
                "Archive URL Discovery (gau)",
                "Second Independent Crawler (GoSpider)",
                "DNS Toolkit (dnsx)",
                "WAF Bypass Testing (WhatWaf)",
                "Prototype Pollution Testing (ppmap)",
            ):
                with self.subTest(label=label):
                    self.assertIn(label, source)

            # These adapters require passwords in target strings or process arguments.
            # The public API deliberately rejects embedded credentials until a safer
            # dedicated credential-entry flow exists, so don't advertise them as runnable.
            for label in (
                "Credential Audit (Impacket secretsdump)",
                "Domain Relationship Mapping (BloodHound collector)",
                "LDAP Directory Dump (ldapdomaindump)",
                "Kerberoasting Audit",
            ):
                with self.subTest(label=label):
                    self.assertNotIn(label, source)

    def test_all_existing_supported_phrases_keep_their_tool_mapping(self):
        expected = {
            "find subdomains for example.com": "subdomain_scan",
            "scan example.com for open ports": "port_scan",
            "find exposed directories on example.com": "directory_scan",
            "check example.com for web vulnerabilities": "vuln_scan",
            "test example.com for sql injection": "sqli_scan",
            "check tls for example.com": "tls_scan",
            "scan example.com for exposed secrets": "secret_scan",
            "crawl example.com": "crawl_scan",
            "find hidden parameters on example.com": "param_scan",
            "check the technology on example.com": "tech_scan",
            "find emails for example.com": "osint_scan",
            "check example.com for wordpress issues": "wordpress_scan",
            "do a deep subdomain scan on example.com": "deep_subdomain_scan",
            "check example.com for xss": "xss_scan",
            "check if example.com is behind a waf": "waf_scan",
            "check dns records for example.com": "dns_scan",
            "check example.com for command injection": "cmdi_scan",
            "run a full web scan on example.com": "web_scan",
            "do a quick port scan on example.com": "fast_port_scan",
            "check if example.com is alive": "probe_scan",
            "find old urls for example.com": "history_scan",
            "check example.com for subdomain takeover": "takeover_scan",
            "check example.com for cors issues": "cors_scan",
            "take a screenshot of example.com": "screenshot_scan",
            "check example.com for ssti": "ssti_scan",
            "find api routes on example.com": "api_scan",
            "check example.com for exposed git": "git_scan",
            "check the cms on example.com": "cms_scan",
            "check example.com for open redirects": "redirect_scan",
            "check example.com for open buckets": "bucket_scan",
            "find document metadata for example.com": "metadata_scan",
            "check example.com joomla": "joomla_scan",
            "check example.com security headers": "headers_scan",
            "check example.com drupal": "drupal_scan",
            "check example.com for vulnerable js libraries": "jslib_scan",
            "do a quick tls check on example.com": "quick_tls_scan",
            "check example.com for nosql injection": "nosqli_scan",
            "check robots.txt for example.com": "robots_scan",
            "check example.com for xxe": "xxe_scan",
            "check email someone@example.com": "email_scan",
            "run a zap scan on example.com": "zap_scan",
            "deep scan example.com for secrets": "verified_secret_scan",
            "check example.com for default credentials": "default_creds_scan",
            "find lookalike domains for example.com": "typosquat_scan",
            "do a deep crawl of example.com": "deep_crawl_scan",
            "find the origin ip for example.com": "origin_ip_scan",
            "find virtual hosts on example.com": "vhost_scan",
            "check example.com for smb shares": "smb_scan",
            "check certificate for example.com": "cert_scan",
            "check email someone@example.com": "email_scan",
            "show me the findings": "show_findings",
            "generate my report": "generate_report",
        }
        phrases = list_supported_phrases()
        self.assertEqual(set(phrases), set(expected))
        for phrase in phrases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertIsNotNone(intent)
                if phrase in expected:
                    self.assertEqual(intent.tool, expected[phrase])


    def test_tls_certificate_patterns_use_valid_regex_whitespace(self):
        for phrase in (
            "check tls certificate for example.com",
            "check ssl certificate for example.com",
        ):
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertIsNotNone(intent)
                self.assertEqual(intent.tool, "cert_scan")
                self.assertEqual(intent.target, "example.com")

    def test_topic_matching_does_not_match_inside_unrelated_words(self):
        from parser.topics import find_tool_in_text
        self.assertIsNone(find_tool_in_text("this sentence mentions portsomething"))
        self.assertIsNone(find_tool_in_text("the help panel is annoying"))


    def test_negated_tool_is_not_selected(self):
        intent = parse("do not run sql injection against example.com")
        self.assertIsNone(intent)

    def test_conflicting_tool_mentions_are_not_guessed(self):
        intent = parse("check example.com for sql injection and xss")
        self.assertIsNone(intent)

    def test_tool_names_inside_target_are_not_intent(self):
        from parser.topics import find_tool_in_text
        self.assertIsNone(find_tool_in_text("check https://sql-injection.example.com"))


if __name__ == "__main__":
    unittest.main()
