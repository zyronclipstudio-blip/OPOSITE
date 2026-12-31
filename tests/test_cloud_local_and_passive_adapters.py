"""Offline contract tests for local-cloud, dependency, and passive lookup adapters.

Every external process and HTTP call is mocked. These tests do not contact cloud
accounts, public targets, or third-party services.
"""

import json
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from engine import registry
from engine.adapters import (
    cloudsplaining_adapter,
    firebase_scan_adapter,
    internetdb_adapter,
    osvscanner_adapter,
    prowler_adapter,
    scoutsuite_adapter,
    trivy_adapter,
)
from engine.adapters.base import LOCAL_ONLY_BINARIES


class LocalCloudAdapterTests(unittest.TestCase):
    def test_prowler_runs_read_only_aws_audit_and_parses_failed_checks(self):
        output = json.dumps([
            {"status_code": "FAIL", "finding_info": {"title": "S3 bucket encryption"}},
            {"status_code": "PASS", "finding_info": {"title": "Ignored passing check"}},
        ])
        with (
            patch.object(prowler_adapter, "check_binary", return_value=True),
            patch.object(
                prowler_adapter, "run",
                return_value=SimpleNamespace(returncode=0, stdout=output, stderr=""),
            ) as run,
        ):
            result = prowler_adapter.scan("aws-profile")

        run.assert_called_once_with(
            ["prowler", "aws", "--output-formats", "json-ocsf", "--quiet"],
            timeout=240,
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["S3 bucket encryption"])
        self.assertIs(registry._REGISTRY["cloud_scan"], prowler_adapter.scan)
        self.assertIn("prowler", LOCAL_ONLY_BINARIES)

    def test_scoutsuite_rejects_unknown_provider_before_running(self):
        with (
            patch.object(scoutsuite_adapter, "check_binary") as check,
            patch.object(scoutsuite_adapter, "run") as run,
        ):
            result = scoutsuite_adapter.scan("oracle")

        self.assertFalse(result.ok)
        self.assertIn("aws, azure, or gcp", result.error)
        check.assert_not_called()
        run.assert_not_called()

    def test_scoutsuite_uses_no_browser_and_extracts_report_findings(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            report_dir = os.path.join(temp_dir, "scoutsuite-report-aws")
            result_file_dir = os.path.join(report_dir, "aws")
            os.makedirs(result_file_dir)
            result_file = os.path.join(result_file_dir, "scoutsuite_results.js")
            with open(result_file, "w", encoding="utf-8") as handle:
                handle.write(
                    "scoutsuite_results = "
                    + json.dumps({
                        "services": {
                            "s3": {
                                "findings": {
                                    "public_bucket": {
                                        "level": "danger",
                                        "items": [{"name": "fixture-bucket"}],
                                    }
                                }
                            }
                        }
                    })
                )

            with (
                patch.object(scoutsuite_adapter.os, "getcwd", return_value=temp_dir),
                patch.object(scoutsuite_adapter, "check_binary", return_value=True),
                patch.object(
                    scoutsuite_adapter, "run",
                    return_value=SimpleNamespace(returncode=0, stdout="audit complete", stderr=""),
                ) as run,
            ):
                result = scoutsuite_adapter.scan("aws")

        run.assert_called_once_with(
            ["scout", "aws", "--no-browser", "--report-dir", report_dir],
            timeout=180,
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.findings, ["[danger] s3: public_bucket"])
        self.assertIs(registry._REGISTRY["cloud_config_scan"], scoutsuite_adapter.scan)
        self.assertIn("scout", LOCAL_ONLY_BINARIES)

    def test_cloudsplaining_downloads_then_scans_local_iam_policy(self):
        first = SimpleNamespace(returncode=0, stdout="downloaded", stderr="")
        second = SimpleNamespace(returncode=0, stdout="No privilege escalation risks", stderr="")
        with tempfile.TemporaryDirectory() as temp_dir:
            with (
                patch.object(cloudsplaining_adapter.os, "getcwd", return_value=temp_dir),
                patch.object(cloudsplaining_adapter, "check_binary", return_value=True),
                patch.object(cloudsplaining_adapter, "run", side_effect=[first, second]) as run,
            ):
                result = cloudsplaining_adapter.scan("aws")

        report_dir = os.path.join(temp_dir, "cloudsplaining-report")
        self.assertEqual(run.call_count, 2)
        self.assertEqual(
            run.call_args_list[0].args[0],
            ["cloudsplaining", "download", "--output", report_dir],
        )
        self.assertEqual(run.call_args_list[1].args[0], [
            "cloudsplaining", "scan",
            "--input-file", os.path.join(report_dir, "default.json"),
            "--output", report_dir,
        ])
        self.assertTrue(result.ok)
        self.assertIn("No privilege escalation risks", result.findings[0])
        self.assertIs(registry._REGISTRY["iam_risk_scan"], cloudsplaining_adapter.scan)
        self.assertIn("cloudsplaining", LOCAL_ONLY_BINARIES)

    def test_cloudsplaining_rejects_non_aws_target_without_process_access(self):
        with (
            patch.object(cloudsplaining_adapter, "check_binary") as check,
            patch.object(cloudsplaining_adapter, "run") as run,
        ):
            result = cloudsplaining_adapter.scan("example.com")

        self.assertFalse(result.ok)
        self.assertIn("only checks AWS", result.error)
        check.assert_not_called()
        run.assert_not_called()


class LocalProjectAndImageAdapterTests(unittest.TestCase):
    def test_trivy_builds_selected_scanner_command_and_redacts_secret_values(self):
        output = json.dumps({
            "Results": [{
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2099-0001",
                    "Severity": "HIGH",
                    "PkgName": "fixture-lib",
                    "InstalledVersion": "1.0.0",
                }],
                "Secrets": [{
                    "RuleID": "generic-api-key",
                    "Severity": "CRITICAL",
                    "Title": "API key",
                    "Match": "fixture-secret-do-not-print",
                }],
            }]
        })
        with (
            patch.object(trivy_adapter, "check_binary", return_value=True),
            patch.object(
                trivy_adapter, "run",
                return_value=SimpleNamespace(returncode=0, stdout=output, stderr=""),
            ) as run,
        ):
            result = trivy_adapter.scan(
                "oposite-fixture:latest",
                {"scanners": ["vuln", "secret"]},
            )

        run.assert_called_once_with(
            [
                "trivy", "image", "--format", "json", "--quiet",
                "--scanners", "vuln,secret", "oposite-fixture:latest",
            ],
            timeout=180,
        )
        self.assertTrue(result.ok)
        self.assertTrue(any("CVE-2099-0001" in item for item in result.findings))
        self.assertTrue(any("[SECRET] generic-api-key" in item for item in result.findings))
        self.assertFalse(any("fixture-secret-do-not-print" in item for item in result.findings))
        self.assertIs(registry._REGISTRY["container_scan"], trivy_adapter.scan)

    def test_trivy_rejects_unsupported_scanner_options_before_process_access(self):
        with (
            patch.object(trivy_adapter, "check_binary") as check,
            patch.object(trivy_adapter, "run") as run,
        ):
            result = trivy_adapter.scan("fixture:latest", {"scanners": ["vuln", "shell"]})

        self.assertFalse(result.ok)
        self.assertIn("Choose Trivy scanners", result.error)
        check.assert_called_once_with("trivy")
        run.assert_not_called()

    def test_osv_scanner_requires_a_real_local_project_directory(self):
        with (
            patch.object(osvscanner_adapter, "check_binary", return_value=True),
            patch.object(osvscanner_adapter, "run") as run,
        ):
            result = osvscanner_adapter.scan("/path/that/does/not/exist")

        self.assertFalse(result.ok)
        self.assertIn("isn't a folder", result.error)
        run.assert_not_called()

    def test_osv_scanner_parses_findings_and_accepts_findings_exit_code(self):
        output = json.dumps({
            "results": [{
                "source": {"path": "requirements.txt"},
                "packages": [{
                    "package": {"name": "fixture-package", "version": "1.2.3"},
                    "vulnerabilities": [{"id": "GHSA-fixture-0001"}],
                }],
            }]
        })
        with tempfile.TemporaryDirectory() as project_dir:
            with (
                patch.object(osvscanner_adapter, "check_binary", return_value=True),
                patch.object(
                    osvscanner_adapter, "run",
                    return_value=SimpleNamespace(returncode=1, stdout=output, stderr=""),
                ) as run,
            ):
                result = osvscanner_adapter.scan(project_dir)

        run.assert_called_once_with(
            ["osv-scanner", "scan", "source", "--format", "json", "-r", project_dir],
            timeout=90,
        )
        self.assertTrue(result.ok)  # OSV-Scanner uses exit 1 when it finds vulnerabilities.
        self.assertTrue(any("GHSA-fixture-0001" in item for item in result.findings))
        self.assertIs(registry._REGISTRY["dependency_scan"], osvscanner_adapter.scan)


class PassiveLookupAdapterTests(unittest.TestCase):
    def test_firebase_scanner_passes_a_single_site_file_and_cleans_it_up(self):
        captured = {}

        def fake_run(command, timeout):
            captured["command"] = list(command)
            captured["timeout"] = timeout
            with open(command[2], encoding="utf-8") as handle:
                captured["site_file"] = handle.read()
            return SimpleNamespace(
                returncode=0,
                stdout="No public database exposed",
                stderr="",
            )

        with patch.object(firebase_scan_adapter, "check_binary", return_value=True):
            with patch.object(firebase_scan_adapter, "run", side_effect=fake_run):
                result = firebase_scan_adapter.scan("demo.firebaseio.com")

        site_file = captured["command"][2]
        self.assertEqual(captured["command"][:2], ["firebase-scanner", "--sites"])
        self.assertEqual(captured["site_file"], "demo.firebaseio.com\n")
        self.assertEqual(captured["timeout"], 45)
        self.assertFalse(os.path.exists(site_file))
        self.assertTrue(result.ok)
        self.assertIs(registry._REGISTRY["firebase_scan"], firebase_scan_adapter.scan)

    def test_internetdb_parses_passive_lookup_and_does_not_require_an_api_key(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = json.dumps({
            "ports": [443, 8443],
            "vulns": ["CVE-2099-0002"],
            "hostnames": ["fixture.example"],
            "tags": ["cloud"],
        }).encode("utf-8")
        with patch.object(internetdb_adapter.urllib.request, "urlopen", return_value=response) as urlopen:
            result = internetdb_adapter.scan("203.0.113.10")

        urlopen.assert_called_once_with(
            "https://internetdb.shodan.io/203.0.113.10",
            timeout=15,
        )
        self.assertTrue(result.ok)
        self.assertTrue(any("443, 8443" in item for item in result.findings))
        self.assertTrue(any("CVE-2099-0002" in item for item in result.findings))
        self.assertIs(registry._REGISTRY["exposure_scan"], internetdb_adapter.scan)

    def test_internetdb_returns_a_controlled_error_for_malformed_service_json(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = b'{"ports": "not-a-list"}'
        with patch.object(internetdb_adapter.urllib.request, "urlopen", return_value=response):
            result = internetdb_adapter.scan("203.0.113.11")

        self.assertFalse(result.ok)
        self.assertIn("invalid response", result.error)


if __name__ == "__main__":
    unittest.main()
