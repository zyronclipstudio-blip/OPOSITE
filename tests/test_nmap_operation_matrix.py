"""Real-operation coverage for the Nmap English command matrix."""

import unittest

from parser.dictionary import parse
from engine.adapters.nmap_adapter import _build_command


class NmapOperationMatrixTests(unittest.TestCase):
    def test_all_help_profiles_parse_to_distinct_typed_operations(self):
        port_profiles = [
            ("for top 20 ports", {"port_spec": "top", "top_ports": 20}),
            ("for top 100 ports", {"port_spec": "top", "top_ports": 100}),
            ("for top 1000 ports", {"port_spec": "top", "top_ports": 1000}),
            ("for all ports", {"port_spec": "all"}),
            ("ports 22,80,443", {"port_spec": "explicit", "ports": "22,80,443"}),
        ]
        modes = [
            ("using TCP scan", {}),
            ("using UDP", {"transport": "udp"}),
            ("and service version detection", {"service_detection": True}),
            ("and operating system detection", {"os_detection": True}),
            ("with service version detection and operating system detection", {"service_detection": True, "os_detection": True}),
            ("with a slow scan", {"timing": 2}),
            ("with normal timing", {"timing": 3}),
            ("with a fast scan", {"timing": 4}),
            ("using UDP with service version detection", {"transport": "udp", "service_detection": True}),
            ("using UDP with a slow scan", {"transport": "udp", "timing": 2}),
        ]

        seen = set()
        for port_phrase, port_options in port_profiles:
            for mode_phrase, mode_options in modes:
                command = f"scan example.com {port_phrase} {mode_phrase}"
                with self.subTest(command=command):
                    intent = parse(command)
                    self.assertIsNotNone(intent, command)
                    self.assertEqual(intent.tool, "port_scan")
                    expected = {**port_options, **mode_options}
                    for key, value in expected.items():
                        self.assertEqual(intent.extra.get(key), value, command)
                    seen.add((intent.tool, tuple(sorted(intent.extra.items()))))

        self.assertEqual(len(seen), 50)

    def test_unsupported_evasion_modes_are_rejected(self):
        for command in (
            "scan example.com for open ports with stealth scan",
            "scan example.com for open ports with decoy scan",
            "scan example.com for open ports with packet fragmentation",
            "scan example.com for open ports with aggressive scan",
        ):
            with self.subTest(command=command):
                self.assertIsNone(parse(command))


if __name__ == "__main__":
    unittest.main()
