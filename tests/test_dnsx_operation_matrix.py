"""Parser and adapter coverage for DNS record types with bounded query rates."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from parser.dictionary import parse
from engine.adapters import dnsx_adapter


class DnsxOperationMatrixTests(unittest.TestCase):
    def test_50_record_type_and_rate_profiles_build_expected_argv(self):
        records = [
            ("A", "-a"), ("AAAA", "-aaaa"), ("CNAME", "-cname"),
            ("MX", "-mx"), ("TXT", "-txt"), ("NS", "-ns"),
            ("SRV", "-srv"), ("PTR", "-ptr"), ("SOA", "-soa"),
            ("CAA", "-caa"),
        ]
        rates = [5, 10, 25, 50, 100]
        seen = set()
        for record, flag in records:
            for rate in rates:
                command = (
                    f"look up {record} DNS records for example.com "
                    f"at {rate} queries per second"
                )
                expected = {"record_types": [record.lower()], "rate_limit": rate}
                with self.subTest(command=command):
                    intent = parse(command)
                    self.assertIsNotNone(intent, command)
                    self.assertEqual(intent.tool, "dns_toolkit_scan")
                    self.assertEqual(intent.extra, expected)

                    fake_process = SimpleNamespace(returncode=0, stdout="example.com", stderr="")
                    with patch.object(dnsx_adapter, "check_binary", return_value=True), patch.object(
                        dnsx_adapter, "run", return_value=fake_process
                    ) as run_tool:
                        result = dnsx_adapter.scan("example.com", options=intent.extra)

                    self.assertTrue(result.ok, command)
                    argv = run_tool.call_args.args[0]
                    self.assertIn(flag, argv)
                    self.assertEqual(argv[argv.index("-rl") + 1], str(rate))
                    self.assertEqual(run_tool.call_args.kwargs["input_text"], "example.com\n")
                    seen.add((record, rate))

        self.assertEqual(len(seen), 50)


if __name__ == "__main__":
    unittest.main()
