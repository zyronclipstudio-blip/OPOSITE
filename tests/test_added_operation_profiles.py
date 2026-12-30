"""Regression tests for the additional Naabu, Subfinder, Checkov and GoSpider profiles."""

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import checkov_adapter, gospider_adapter, naabu_adapter, subfinder_adapter


class AddedOperationParserTests(unittest.TestCase):
    def test_subfinder_passive_profiles(self):
        recursive = parse("find subdomains for example.com recursively")
        self.assertEqual(recursive.tool, "subdomain_scan")
        self.assertEqual(recursive.extra, {"recursive": True})

        all_sources = parse("find subdomains for example.com using all passive sources")
        self.assertEqual(all_sources.extra, {"all_sources": True})

    def test_naabu_port_selection_and_rate_profiles(self):
        full = parse("do a fast port scan on example.com for all ports")
        self.assertEqual(full.tool, "fast_port_scan")
        self.assertEqual(full.extra, {"top_ports": "full"})

        top = parse("do a fast port scan on example.com for top 1000 ports")
        self.assertEqual(top.extra, {"top_ports": "1000"})

        explicit = parse("do a fast port scan on example.com ports 22,80,443")
        self.assertEqual(explicit.extra, {"ports": "22,80,443"})

        rate = parse("do a fast port scan on example.com at 250 probes per second")
        self.assertEqual(rate.extra, {"rate": 250})

        services = parse("do a fast port scan on example.com with service discovery")
        self.assertEqual(services.extra, {"service_discovery": True})

        self.assertIsNone(parse("do a fast port scan on example.com at 9999 probes per second"))
        self.assertIsNone(parse("do a fast port scan on example.com ports 80-20"))

    def test_checkov_framework_profiles(self):
        cases = (
            ("check my terraform at ./infra", "terraform"),
            ("check my kubernetes at ./infra", "kubernetes"),
            ("check my dockerfile at ./infra", "dockerfile"),
            ("check my cloudformation at ./infra", "cloudformation"),
            ("check my helm at ./infra", "helm"),
            ("check my serverless at ./infra", "serverless"),
            ("check my openapi at ./infra", "openapi"),
        )
        for phrase, expected in cases:
            with self.subTest(phrase=phrase):
                intent = parse(phrase)
                self.assertEqual(intent.tool, "iac_scan")
                self.assertEqual(intent.extra, {"frameworks": [expected]})

    def test_gospider_depth_sitemap_and_user_agent_profiles(self):
        depth = parse("run a spider on example.com to depth 4")
        self.assertEqual(depth.tool, "spider_scan")
        self.assertEqual(depth.extra, {"depth": 4})

        sitemap = parse("run a spider on example.com and include sitemap")
        self.assertEqual(sitemap.extra, {"sitemap": True})

        mobile = parse("run a spider on example.com with mobile user agent")
        self.assertEqual(mobile.extra, {"user_agent": "mobi"})


class AddedAdapterCommandTests(unittest.TestCase):
    @staticmethod
    def process(stdout=""):
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    def test_naabu_builds_bounded_args_and_preserves_default(self):
        with patch.object(naabu_adapter, "check_binary", return_value=True), patch.object(
            naabu_adapter, "run", return_value=self.process()
        ) as run:
            default = naabu_adapter.scan("example.com")
        self.assertTrue(default.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["naabu", "-host", "example.com", "-silent", "-skip-host-discovery", "-top-ports", "100"],
        )

        with patch.object(naabu_adapter, "check_binary", return_value=True), patch.object(
            naabu_adapter, "run", return_value=self.process()
        ) as run:
            result = naabu_adapter.scan(
                "example.com",
                options={"ports": "22,80,443", "rate": 250, "service_discovery": True},
            )
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["naabu", "-host", "example.com", "-silent", "-skip-host-discovery", "-p", "22,80,443", "-rate", "250", "-sD"],
        )

    def test_naabu_rejects_raw_or_unsafe_arguments(self):
        with patch.object(naabu_adapter, "check_binary", return_value=True), patch.object(
            naabu_adapter, "run"
        ) as run:
            result = naabu_adapter.scan("example.com", options={"ports": "80;touch /tmp/x"})
        self.assertFalse(result.ok)
        run.assert_not_called()

    def test_subfinder_builds_passive_profiles(self):
        with patch.object(subfinder_adapter, "check_binary", return_value=True), patch.object(
            subfinder_adapter, "run", return_value=self.process("www.example.com")
        ) as run:
            result = subfinder_adapter.scan("example.com", options={"recursive": True, "all_sources": True})
        self.assertTrue(result.ok)
        self.assertEqual(
            run.call_args.args[0],
            ["subfinder", "-d", "example.com", "-silent", "-recursive", "-all"],
        )
        self.assertEqual(result.findings, ["www.example.com"])

    def test_checkov_framework_and_severity_options_are_allowlisted(self):
        with patch.object(checkov_adapter, "check_binary", return_value=True), patch.object(
            checkov_adapter.os.path, "exists", return_value=True
        ), patch.object(checkov_adapter, "run", return_value=self.process("[]")) as run:
            result = checkov_adapter.scan(
                "./infra",
                options={"frameworks": ["terraform", "kubernetes"]},
            )
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertEqual(command[command.index("--framework") + 1:command.index("--framework") + 3], ["terraform", "kubernetes"])

        with patch.object(checkov_adapter, "check_binary", return_value=True), patch.object(
            checkov_adapter.os.path, "exists", return_value=True
        ), patch.object(checkov_adapter, "run") as run:
            result = checkov_adapter.scan("./infra", options={"frameworks": ["--help"]})
        self.assertFalse(result.ok)
        run.assert_not_called()

    def test_gospider_depth_sitemap_and_user_agent(self):
        with patch.object(gospider_adapter, "check_binary", return_value=True), patch.object(
            gospider_adapter, "run", return_value=self.process("https://example.com/a")
        ) as run:
            result = gospider_adapter.scan(
                "example.com",
                options={"depth": 4, "sitemap": True, "user_agent": "mobi"},
            )
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertEqual(command[:8], [
            "gospider", "-s", "https://example.com", "-d", "4", "-q",
            "-u", "mobi",
        ])
        self.assertEqual(command[8], "-o")
        self.assertTrue(command[9].startswith("/tmp/oposite_gospider_"))
        self.assertEqual(command[10], "--sitemap")
        self.assertFalse(Path(command[9]).exists(), "GoSpider temporary output directory must be removed")
        self.assertEqual(result.findings, ["https://example.com/a"])


if __name__ == "__main__":
    unittest.main()
