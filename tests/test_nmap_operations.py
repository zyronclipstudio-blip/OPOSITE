"""Regression tests for OPOSITE's bounded Nmap operation profiles."""

import unittest

from engine.adapters.nmap_adapter import _build_command
from parser.dictionary import parse


class NmapOperationParserTests(unittest.TestCase):
    def test_default_scan_stays_compatible(self):
        intent = parse("scan example.com for open ports")
        self.assertIsNotNone(intent)
        self.assertEqual(intent.tool, "port_scan")
        self.assertEqual(intent.extra, {})

    def test_all_ports_and_top_ports_are_typed(self):
        all_ports = parse("scan example.com for all ports")
        self.assertEqual(all_ports.extra, {"port_spec": "all"})

        top_ports = parse("scan example.com for top 100 ports")
        self.assertEqual(top_ports.extra, {"port_spec": "top", "top_ports": 100})

    def test_explicit_ports_are_extracted_without_shell_text(self):
        intent = parse("scan example.com ports 22,80,443")
        self.assertEqual(intent.extra, {"port_spec": "explicit", "ports": "22,80,443"})

    def test_udp_service_and_os_modes_are_detected(self):
        udp = parse("scan example.com for udp ports")
        self.assertEqual(udp.extra, {"transport": "udp"})

        services = parse("scan example.com for open ports and service version detection")
        self.assertEqual(services.extra, {"service_detection": True})

        os_detection = parse("scan example.com for open ports and operating system detection")
        self.assertEqual(os_detection.extra, {"os_detection": True})

    def test_slow_timing_mode_is_detected(self):
        intent = parse("scan example.com for open ports with a slow scan")
        self.assertEqual(intent.extra, {"timing": 2})

    def test_unsupported_high_risk_modes_are_not_silently_ignored(self):
        self.assertIsNone(parse("scan example.com for open ports and nse script scan"))
        self.assertIsNone(parse("scan example.com using a stealth scan"))


class NmapCommandBuilderTests(unittest.TestCase):
    def test_default_argv_is_unchanged(self):
        command, timeout = _build_command("example.com")
        self.assertEqual(
            command,
            ["nmap", "-T4", "-Pn", "--top-ports", "20", "example.com"],
        )
        self.assertEqual(timeout, 90)

    def test_all_ports_and_udp_argv(self):
        command, timeout = _build_command(
            "example.com",
            {"port_spec": "all", "transport": "udp", "timing": 2},
        )
        self.assertEqual(command, ["nmap", "-T2", "-Pn", "-sU", "-p-", "example.com"])
        self.assertEqual(timeout, 270)

    def test_explicit_ports_service_and_os_detection(self):
        command, timeout = _build_command(
            "example.com",
            {
                "port_spec": "explicit",
                "ports": "22,80,443,8000-8010",
                "service_detection": True,
                "os_detection": True,
                "timing": 3,
            },
        )
        self.assertEqual(
            command,
            [
                "nmap", "-T3", "-Pn", "-sV", "-O", "-p",
                "22,80,443,8000-8010", "example.com",
            ],
        )
        self.assertEqual(timeout, 210)

    def test_unknown_or_malicious_values_are_rejected(self):
        invalid = (
            {"unexpected": "-A"},
            {"port_spec": "explicit", "ports": "80;touch /tmp/pwned"},
            {"port_spec": "explicit", "ports": "65536"},
            {"port_spec": "explicit", "ports": "443-80"},
            {"port_spec": "top", "top_ports": 1001},
            {"timing": 5},
            {"transport": "raw"},
        )
        for options in invalid:
            with self.subTest(options=options):
                with self.assertRaises(ValueError):
                    _build_command("example.com", options)


if __name__ == "__main__":
    unittest.main()
