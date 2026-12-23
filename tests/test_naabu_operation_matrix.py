"""Parser and argv regression coverage for all Naabu profile combinations."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import naabu_adapter


class NaabuOperationMatrixTests(unittest.TestCase):
    def test_all_50_port_profile_rate_and_service_combinations(self):
        profiles = [
            ("for top 100 ports", {"top_ports": "100"}),
            ("for top 1000 ports", {"top_ports": "1000"}),
            ("for all ports", {"top_ports": "full"}),
            ("ports 22,80,443", {"ports": "22,80,443"}),
            ("ports 3000,5000,8000,8080,8443", {"ports": "3000,5000,8000,8080,8443"}),
        ]
        rates = [25, 100, 250, 500, 1000]
        seen = set()
        for profile_phrase, profile_options in profiles:
            for rate in rates:
                for service_discovery in (False, True):
                    command = (
                        "do a fast port scan on example.com "
                        + profile_phrase
                        + f" at {rate} probes per second"
                        + (" with service discovery" if service_discovery else "")
                    )
                    expected = {**profile_options, "rate": rate}
                    if service_discovery:
                        expected["service_discovery"] = True
                    with self.subTest(command=command):
                        intent = parse(command)
                        self.assertIsNotNone(intent, command)
                        self.assertEqual(intent.tool, "fast_port_scan")
                        self.assertEqual(intent.extra, expected)

                        fake_process = SimpleNamespace(returncode=0, stdout="", stderr="")
                        with patch.object(naabu_adapter, "check_binary", return_value=True), patch.object(
                            naabu_adapter, "run", return_value=fake_process
                        ) as run_tool:
                            result = naabu_adapter.scan("example.com", options=intent.extra)

                        self.assertTrue(result.ok, command)
                        argv = run_tool.call_args.args[0]
                        self.assertEqual(argv[argv.index("-host") + 1], "example.com")
                        self.assertEqual(argv[argv.index("-rate") + 1], str(rate))
                        self.assertEqual("-sD" in argv, service_discovery)
                        if "ports" in expected:
                            self.assertEqual(argv[argv.index("-p") + 1], expected["ports"])
                        elif expected["top_ports"] == "full":
                            self.assertEqual(argv[argv.index("-p") + 1], "-")
                        else:
                            self.assertEqual(argv[argv.index("-top-ports") + 1], expected["top_ports"])
                        seen.add(tuple(sorted(expected.items())))

        self.assertEqual(len(seen), 50)


if __name__ == "__main__":
    unittest.main()
