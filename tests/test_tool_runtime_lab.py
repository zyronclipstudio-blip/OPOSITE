"""Regression tests for the isolated tool-runtime lab manifest and coverage."""
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from scripts.run_tool_runtime_lab import (
    cleanup_case_container, docker_case_args, generate_dummy_aws_credentials,
    case_result_passed, load_manifest, materialize_workspace_fixture,
    registry_inventory, safe_output_excerpt,
    validate_manifest, normalize_terminal_output,
    create_tls_fixture, create_smtp_fixture, create_ftp_fixture, create_smb_fixture, create_whois_fixture, create_web_fixture,
    create_hydra_fixture, create_ssh_fixture, create_websocket_fixture, create_rdp_fixture,
    execute_case_queue,
)
from scripts.install_pre_push_hook import HOOK_CONTENT


class ToolRuntimeLabManifestTests(unittest.TestCase):
    def test_runtime_lab_batches_up_to_20_distinct_tools_with_ten_workers(self):
        from scripts.run_tool_runtime_lab import (
            DEFAULT_BATCH_SIZE, DEFAULT_WORKERS, MAX_BATCH_SIZE, MAX_WORKERS,
            iter_case_batches,
        )
        cases = [{"id": f"case-{index}"} for index in range(121)]
        batches = list(iter_case_batches(cases))
        self.assertEqual([len(batch) for batch in batches], [20, 20, 20, 20, 20, 20, 1])
        self.assertEqual([case["id"] for batch in batches for case in batch],
                         [case["id"] for case in cases])
        self.assertEqual(DEFAULT_BATCH_SIZE, 20)
        self.assertEqual(DEFAULT_WORKERS, 10)
        self.assertEqual(MAX_BATCH_SIZE, 20)
        self.assertEqual(MAX_WORKERS, 10)
        with self.assertRaisesRegex(ValueError, "batch_size must be between"):
            list(iter_case_batches(cases, 21))
        with self.assertRaisesRegex(ValueError, "batch_size must be between"):
            list(iter_case_batches(cases, 0))
        grouped_cases = [
            {"id": "tool-a-one", "tool": "tool-a"},
            {"id": "tool-b-one", "tool": "tool-b"},
            {"id": "tool-a-two", "tool": "tool-a"},
            {"id": "tool-c-one", "tool": "tool-c"},
        ]
        grouped_batches = list(iter_case_batches(grouped_cases, 2))
        self.assertEqual([[case["tool"] for case in batch] for batch in grouped_batches],
                         [["tool-a", "tool-a", "tool-b"], ["tool-c"]])

    def test_continuous_queue_keeps_workers_bounded_and_records_failures_without_stopping(self):
        import threading
        import time

        cases = [
            {"id": f"case-{index}", "tool": f"tool-{index}", "binary": "fake", "profile": "local"}
            for index in range(8)
        ]
        profiles = {"local": {}}
        lock = threading.Lock()
        active = 0
        peak = 0

        def fake_execute(case, profile, image, network):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                time.sleep(0.02)
                if case["id"] == "case-2":
                    raise RuntimeError("injected case failure")
                return {"id": case["id"], "tool": case["tool"], "binary": "fake",
                        "status": "passed", "expected_output_matched": True,
                        "duration_seconds": 0.02, "output_excerpt": "", "reason": ""}
            finally:
                with lock:
                    active -= 1

        with mock.patch("scripts.run_tool_runtime_lab.execute_case", side_effect=fake_execute):
            results = execute_case_queue(cases, profiles, "image", "network", workers_limit=3)

        self.assertEqual(len(results), len(cases))
        self.assertEqual({result["id"] for result in results}, {case["id"] for case in cases})
        self.assertEqual(sum(result["status"] == "failed" for result in results), 1)
        self.assertLessEqual(peak, 3)
        self.assertGreater(peak, 1)



    def test_auxiliary_worker_images_route_cases_and_limit_same_image_concurrency(self):
        import threading
        import time

        cases = [
            {"id": "zap-one", "tool": "zap_scan", "binary": "zap-baseline.py", "profile": "zap"},
            {"id": "zap-two", "tool": "dom_webapp_scan", "binary": "zap-full-scan.py", "profile": "zap"},
        ]
        profiles = {"zap": {"tool_image": "zap_worker"}}
        lock = threading.Lock()
        active = 0
        peak = 0
        seen_images = []

        def fake_execute(case, profile, image, network):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
                seen_images.append(image)
            try:
                time.sleep(0.02)
                return {
                    "id": case["id"], "tool": case["tool"], "binary": case["binary"],
                    "status": "passed", "expected_output_matched": True,
                    "duration_seconds": 0.02, "output_excerpt": "", "reason": "",
                }
            finally:
                with lock:
                    active -= 1

        with mock.patch("scripts.run_tool_runtime_lab.execute_case", side_effect=fake_execute):
            results = execute_case_queue(
                cases, profiles, "default-tools:lab", "isolated-net",
                workers_limit=4,
                tool_images={"zap_worker": {"image": "zap-tools:lab", "max_concurrent": 1}},
            )

        self.assertEqual(len(results), 2)
        self.assertTrue(all(result["status"] == "passed" for result in results))
        self.assertEqual(seen_images, ["zap-tools:lab", "zap-tools:lab"])
        self.assertEqual(peak, 1)

    def test_pre_push_hook_runs_fast_suite_and_keeps_full_docker_lab_opt_in(self):
        self.assertIn("tests.test_tool_runtime_lab", HOOK_CONTENT)
        self.assertIn("tests.test_tool_wiring_completeness", HOOK_CONTENT)
        self.assertIn("--validate-only", HOOK_CONTENT)
        self.assertIn("OPOSITE_FULL_LAB", HOOK_CONTENT)
        self.assertNotIn(r"\${OPOSITE_FULL_LAB", HOOK_CONTENT)
        self.assertIn('= "1"', HOOK_CONTENT)
        self.assertNotIn("docker build", HOOK_CONTENT)

    def test_web_lab_covers_header_and_waf_fingerprinting(self):
        coverage = validate_manifest(load_manifest())
        self.assertTrue({"headers_scan", "waf_scan"}.issubset(coverage["tested_tools"]))

    def test_web_lab_covers_crawling_and_safe_server_baseline(self):
        manifest = load_manifest()
        cases = {case["id"]: case for case in manifest["cases"]}
        self.assertEqual(cases["katana_same_origin_crawl"]["tool"], "crawl_scan")
        self.assertEqual(cases["nikto_safe_web_server_baseline"]["tool"], "web_scan")
        self.assertEqual(cases["nikto_safe_web_server_baseline"]["command"][-1], "123b")
        self.assertTrue({"crawl_scan", "web_scan"}.issubset(
            validate_manifest(manifest)["tested_tools"]
        ))

    def test_workspace_fixture_cases_use_scoped_read_only_mounts(self):
        manifest = load_manifest()
        workspace_cases = [case for case in manifest["cases"] if "workspace_fixture" in case]
        self.assertEqual(
            {case["tool"] for case in workspace_cases},
            {
                "code_scan", "python_code_scan", "iac_scan", "secret_scan",
                "verified_secret_scan", "go_code_scan", "node_code_scan", "dns_toolkit_scan", "directory_scan", "vuln_scan", "smtp_enum_scan", "jslib_scan", "param_scan",
                "ruby_code_scan", "container_scan", "mobile_scan", "vhost_scan",
                "subdomain_permutation_scan", "iam_risk_scan", "bruteforce_scan", "hash_crack_scan", "ssrf_scan", "dependency_scan",
            },
        )
        for case in workspace_cases:
            with self.subTest(case=case["id"]):
                self.assertTrue(case["workspace_fixture"].startswith("tests/tool_runtime_lab/fixtures/"))
                self.assertTrue(any("{workspace_path}" in arg for arg in case["command"]))
                fixture_path = Path(__file__).resolve().parents[1] / case["workspace_fixture"]
                temporary_workspace = None
                if case.get("writable_log_file") or case.get("synthetic_osv_database"):
                    temporary_workspace, fixture_path = materialize_workspace_fixture(case, fixture_path)
                try:
                    args = docker_case_args(
                        case, "tools:lab", "isolated-net", case["command"],
                        workspace_path=fixture_path,
                        container_name="isolated-net-" + case["id"],
                    )
                    mount = next(
                        args[index + 1]
                        for index, value in enumerate(args[:-1])
                        if value == "--mount" and (
                            args[index + 1].endswith("dst=/workspace")
                            or args[index + 1].endswith("dst=/workspace,readonly")
                        )
                    )
                    if case.get("writable_workspace"):
                        self.assertIn(case["tool"], {"hash_crack_scan", "subdomain_permutation_scan"})
                        self.assertTrue(mount.endswith(",dst=/workspace"))
                        self.assertNotIn("readonly", mount)
                    else:
                        self.assertTrue(mount.endswith(",dst=/workspace,readonly"))
                    self.assertEqual(args[args.index("--name") + 1], "isolated-net-" + case["id"])
                    if case.get("expected_output_file"):
                        self.assertTrue(case["expected_output_file"].startswith("/workspace/"))
                        self.assertIn("--rm", args)
                    else:
                        self.assertIn("--rm", args)
                finally:
                    if temporary_workspace is not None:
                        temporary_workspace.cleanup()

    def test_hashcat_writable_workspace_is_a_disposable_copy(self):
        import os
        from scripts.run_tool_runtime_lab import materialize_workspace_fixture

        source = Path(__file__).resolve().parent / "tool_runtime_lab/fixtures/source-audit"
        source_potfile = source / "hashcat/potfile"
        original = source_potfile.read_text(encoding="utf-8")
        temporary, staged = materialize_workspace_fixture(
            {
                "id": "hashcat_local_synthetic_hash_potfile_display",
                "writable_workspace": True,
            },
            source,
        )
        try:
            self.assertIsNotNone(temporary)
            self.assertNotEqual(staged, source)
            staged_potfile = staged / "hashcat/potfile"
            self.assertTrue(os.access(staged_potfile, os.W_OK))
            staged_potfile.write_text(original + "\n", encoding="utf-8")
            self.assertEqual(source_potfile.read_text(encoding="utf-8"), original)
        finally:
            temporary.cleanup()

    def test_altdns_file_output_is_collected_from_a_disposable_writable_workspace(self):
        import subprocess
        from scripts.run_tool_runtime_lab import execute_case

        manifest_data = load_manifest()
        case = next(
            item for item in manifest_data["cases"]
            if item["id"] == "altdns_local_offline_permutation_generation"
        )
        calls = []
        def fake_docker(args, timeout=180, input_text=None):
            calls.append(args)
            if args[0] == "run":
                mount = args[args.index("--mount") + 1]
                source = Path(mount.split("src=", 1)[1].split(",", 1)[0])
                (source / "altdns" / "permutations.txt").write_text(
                    "dev-api.example\nstaging-api.example\n", encoding="utf-8",
                )
            return subprocess.CompletedProcess(args, 0, "", "")

        with (
            mock.patch("scripts.run_tool_runtime_lab.docker", side_effect=fake_docker),
            mock.patch("scripts.run_tool_runtime_lab.cleanup_case_container", return_value=None),
        ):
            result = execute_case(
                case, manifest_data["profiles"][case["profile"]],
                "tools:lab", "isolated-net",
            )
        self.assertEqual(result["status"], "passed")
        self.assertFalse(any(call[0] == "cp" for call in calls))
        run_args = next(call for call in calls if call[0] == "run")
        self.assertIn("--rm", run_args)
        self.assertIn("dev-api.example", result["output_excerpt"])

    def test_altdns_output_is_precreated_writable_only_in_a_disposable_copy(self):
        import os
        from scripts.run_tool_runtime_lab import materialize_workspace_fixture

        manifest_data = load_manifest()
        case = next(
            item for item in manifest_data["cases"]
            if item["id"] == "altdns_local_offline_permutation_generation"
        )
        source = Path(__file__).resolve().parent / "tool_runtime_lab/fixtures/source-audit"
        temporary, staged = materialize_workspace_fixture(case, source)
        try:
            output_file = staged / "altdns" / "permutations.txt"
            self.assertIsNotNone(temporary)
            self.assertNotEqual(staged, source)
            self.assertTrue(output_file.is_file())
            self.assertTrue(os.access(output_file, os.W_OK))
            self.assertFalse((source / "altdns" / "permutations.txt").exists())
        finally:
            temporary.cleanup()

    def test_ssrfmap_and_dnstwist_use_isolated_local_fixtures(self):
        manifest = load_manifest()
        cases = {case["tool"]: case for case in manifest["cases"]}
        ssrf = cases["ssrf_scan"]
        typosquat = cases["typosquat_scan"]
        self.assertEqual(ssrf["profile"], "web_fixture")
        self.assertIn("{workspace_path}/ssrf/request.txt", ssrf["command"])
        self.assertEqual(typosquat["profile"], "dnstwist_fixture")
        self.assertEqual(typosquat["command"][-1], "{target_alias}")
        self.assertEqual(manifest["profiles"]["dnstwist_fixture"]["target_alias"], "example.com")
        self.assertNotIn("ssrf_scan", manifest["unverified_tools"])
        self.assertNotIn("typosquat_scan", manifest["unverified_tools"])

    def test_web_fixture_ssrf_route_returns_only_synthetic_file_content(self):
        from scripts.run_tool_runtime_lab import create_web_fixture

        temporary = create_web_fixture()
        try:
            script = (Path(temporary.name) / "server.py").read_text(encoding="utf-8")
            self.assertIn('path == "/ssrf"', script)
            self.assertIn("OPOSITE-SSRF-FIXTURE", script)
            self.assertIn("blocked by the OPOSITE disposable SSRF fixture", script)
        finally:
            temporary.cleanup()

    def test_zap_cases_use_bounded_heap_and_only_scoped_writable_runtime_paths(self):
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o755)
            log_path = root / "zap.out"
            log_path.touch()
            log_path.chmod(0o666)
            jvm_path = root / ".ZAP_JVM.properties"
            jvm_path.write_text("-Xmx512m\n", encoding="utf-8")
            jvm_path.chmod(0o644)
            for tool in ("zap_scan", "dom_webapp_scan"):
                with self.subTest(tool=tool):
                    args = docker_case_args(
                        {"tool": tool}, "zap-tools:lab", "isolated-net",
                        ["zap-baseline.py"], zap_log_path=log_path, zap_jvm_path=jvm_path,
                    )
                    tmpfs_args = [
                        args[index + 1] for index, value in enumerate(args[:-1]) if value == "--tmpfs"
                    ]
                    self.assertIn("/tmp:rw,nosuid,size=256m,mode=1777", tmpfs_args)
                    self.assertIn("/home/zap:rw,nosuid,size=256m,mode=1777", tmpfs_args)
                    self.assertIn("/home/zap/.ZAP:rw,nosuid,size=32m,mode=1777", tmpfs_args)
                    self.assertEqual(args[args.index("--workdir") + 1], "/zap")
                    envs = [
                        args[index + 1] for index, value in enumerate(args[:-1]) if value == "--env"
                    ]
                    self.assertIn("HOME=/home/zap", envs)
                    self.assertIn(
                        f"type=bind,src={log_path.resolve()},dst=/zap/zap.out", args
                    )
                    self.assertIn(
                        f"type=bind,src={jvm_path.resolve()},dst=/home/zap/.ZAP/.ZAP_JVM.properties,readonly",
                        args,
                    )
                    self.assertIn("--read-only", args)
                    self.assertEqual(args[args.index("--cap-drop") + 1], "ALL")
                    self.assertIn("no-new-privileges", args)
                    self.assertIn("1g", args)
                    self.assertIn("256", args)

        ordinary_args = docker_case_args(
            {"tool": "nmap"}, "tools:lab", "isolated-net", ["nmap", "-sT"]
        )
        ordinary_tmpfs = [
            ordinary_args[index + 1]
            for index, value in enumerate(ordinary_args[:-1]) if value == "--tmpfs"
        ]
        self.assertEqual(ordinary_tmpfs[0], "/tmp:rw,noexec,nosuid,size=128m")

    def test_target_readiness_probes_run_concurrently_with_a_hard_worker_limit(self):
        import threading
        import time
        from scripts.run_tool_runtime_lab import check_target_readiness

        active = 0
        peak = 0
        lock = threading.Lock()

        def fake_target_is_ready(image, network, ready_url, alias):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return True

        checks = [
            (f"profile-{index}", f"target-{index}", "http://{target_alias}:8081/", f"target-{index}.test")
            for index in range(6)
        ]
        with mock.patch("scripts.run_tool_runtime_lab.target_is_ready", side_effect=fake_target_is_ready):
            failures = check_target_readiness("tools:lab", "isolated-net", checks, max_workers=3)

        self.assertEqual(failures, [])
        self.assertEqual(peak, 3)

    def test_target_readiness_rejects_invalid_worker_limits(self):
        from scripts.run_tool_runtime_lab import check_target_readiness

        with self.assertRaisesRegex(ValueError, "max_workers"):
            check_target_readiness("tools:lab", "isolated-net", [], max_workers=0)

    def test_wpscan_case_uses_the_baked_metadata_cache_home(self):
        case = next(
            item for item in load_manifest()["cases"]
            if item["id"] == "wpscan_local_wordpress_core_discovery_only"
        )
        args = docker_case_args(case, "tools:lab", "isolated-net", case["command"])
        envs = [args[index + 1] for index, value in enumerate(args[:-1]) if value == "--env"]
        self.assertIn("HOME=/home/oposite", envs)
        self.assertNotIn("HOME=/tmp", envs)

    def test_wpscan_discovery_is_not_misreported_as_vulnerability_verification(self):
        coverage = validate_manifest(load_manifest())
        self.assertIn("wordpress_scan", coverage["partial_tools"])
        self.assertIn("wordpress_scan", coverage["pending_tools"])
        self.assertNotIn("wordpress_scan", coverage["tested_tools"])
        case = next(
            item for item in load_manifest()["cases"]
            if item["id"] == "wpscan_local_wordpress_core_discovery_only"
        )
        self.assertEqual(case["verification_scope"], "discovery_only")
        self.assertIn("--no-update", case["command"])
        self.assertNotIn("--api-token", case["command"])

    def test_altdns_missing_workspace_output_is_reported_with_tool_output(self):
        import subprocess
        from scripts.run_tool_runtime_lab import execute_case

        manifest_data = load_manifest()
        case = next(
            item for item in manifest_data["cases"]
            if item["id"] == "altdns_local_offline_permutation_generation"
        )
        def fake_docker(args, timeout=180, input_text=None):
            if args[0] == "run":
                mount = args[args.index("--mount") + 1]
                source = Path(mount.split("src=", 1)[1].split(",", 1)[0])
                (source / "altdns" / "permutations.txt").unlink()
            return subprocess.CompletedProcess(args, 0, "altdns command finished", "")

        with (
            mock.patch("scripts.run_tool_runtime_lab.docker", side_effect=fake_docker),
            mock.patch("scripts.run_tool_runtime_lab.cleanup_case_container", return_value=None),
        ):
            result = execute_case(
                case, manifest_data["profiles"][case["profile"]],
                "tools:lab", "isolated-net",
            )
        self.assertEqual(result["status"], "failed")
        self.assertIn("not created in the disposable workspace", result["reason"])
        self.assertIn("altdns command finished", result["reason"])

    def test_runtime_manifest_restricts_writable_workspace_and_expected_output_files(self):
        manifest = load_manifest()
        cases = {case["id"]: case for case in manifest["cases"]}
        self.assertTrue(cases["hashcat_local_synthetic_hash_potfile_display"]["writable_workspace"])
        self.assertTrue(cases["altdns_local_offline_permutation_generation"]["writable_workspace"])
        self.assertEqual(
            cases["altdns_local_offline_permutation_generation"]["expected_output_file"],
            "/workspace/altdns/permutations.txt",
        )
        self.assertIn(
            "--config-dir",
            cases["kube_bench_local_container_scope_audit"]["command"],
        )
        bad = dict(cases["altdns_local_offline_permutation_generation"])
        bad["expected_output_file"] = "/etc/passwd"
        altered = dict(manifest)
        altered["cases"] = [bad if item["id"] == bad["id"] else item for item in manifest["cases"]]
        with self.assertRaisesRegex(ValueError, "unsafe or unsupported expected_output_file"):
            validate_manifest(altered)
        bad_workspace = dict(cases["hashcat_local_synthetic_hash_potfile_display"])
        bad_workspace["tool"] = "port_scan"
        bad_workspace["binary"] = "nmap"
        bad_workspace["command"] = ["nmap", "-iL", "{workspace_path}/hashcat/md5.txt"]
        altered = dict(manifest)
        altered["cases"] = [
            bad_workspace if item["id"] == bad_workspace["id"] else item
            for item in manifest["cases"]
        ]
        with self.assertRaisesRegex(ValueError, "writable workspace only"):
            validate_manifest(altered)

    def test_photon_and_retire_cases_use_only_local_bounded_inputs(self):
        cases = {case["id"]: case for case in load_manifest()["cases"]}
        photon = cases["photon_local_depth_one_crawl"]
        self.assertEqual(photon["tool"], "deep_crawl_scan")
        self.assertEqual(photon["profile"], "web_fixture")
        self.assertIn("--stdout", photon["command"])
        self.assertNotIn("--dns", photon["command"])
        self.assertNotIn("--wayback", photon["command"])
        self.assertNotIn("--update", photon["command"])
        self.assertIn("http://{target_alias}/", photon["command"])
        self.assertLessEqual(photon["timeout_seconds"], 90)

        retire_case = cases["retire_local_vulnerable_jquery_fixture"]
        self.assertEqual(retire_case["tool"], "jslib_scan")
        self.assertIn("--jsrepo", retire_case["command"])
        repo_path = retire_case["command"][retire_case["command"].index("--jsrepo") + 1]
        self.assertEqual(repo_path, "{workspace_path}/retire/jsrepository.json")
        self.assertIn("--nocache", retire_case["command"])
        self.assertIn("CVE-2012-6708", retire_case["expected_output_regex"])
        self.assertEqual(retire_case["timeout_seconds"], 60)

    def test_arjun_and_dalfox_cases_use_bounded_local_fixture_behavior(self):
        manifest = load_manifest()
        cases = {case["id"]: case for case in manifest["cases"]}

        arjun = cases["arjun_local_search_parameter_discovery"]
        self.assertEqual(arjun["tool"], "param_scan")
        self.assertEqual(arjun["workspace_fixture"], "tests/tool_runtime_lab/fixtures/source-audit")
        self.assertEqual(arjun["timeout_seconds"], 90)
        self.assertEqual(arjun["command"][arjun["command"].index("-w") + 1],
                         "{workspace_path}/arjun/parameters.txt")
        self.assertEqual(arjun["command"][arjun["command"].index("-m") + 1], "GET")
        wordlist = Path(__file__).resolve().parent / "tool_runtime_lab/fixtures/source-audit/arjun/parameters.txt"
        self.assertEqual(len(wordlist.read_text(encoding="utf-8").splitlines()), 20)
        self.assertIn("q", wordlist.read_text(encoding="utf-8").splitlines())

        dalfox = cases["dalfox_local_reflected_xss_fixture"]
        self.assertEqual(dalfox["tool"], "xss_scan")
        self.assertIn(1, dalfox["accepted_exit_codes"])
        self.assertTrue(case_result_passed(dalfox, 1, True))
        self.assertFalse(case_result_passed(dalfox, 1, False))

        self.assertTrue({"param_scan", "xss_scan"}.issubset(
            validate_manifest(manifest)["tested_tools"]
        ))

    def test_batch_one_adds_nine_tools_and_keeps_wpscan_partially_verified(self):
        manifest = load_manifest()
        expected = {
            "ultra_fast_port_scan", "smart_directory_scan", "webapp_fuzz_scan",
            "drupal_scan", "api_fuzz_scan", "ruby_code_scan", "container_scan",
            "mobile_scan", "vhost_scan",
        }
        coverage = validate_manifest(manifest)
        self.assertEqual(len(manifest["cases"]), 77)
        self.assertEqual(len(coverage["tested_tools"]), 75)
        self.assertTrue(expected.issubset(coverage["tested_tools"]))
        self.assertTrue(expected.isdisjoint(coverage["pending_tools"]))
        self.assertIn("wordpress_scan", coverage["pending_tools"])
        self.assertEqual(coverage["partial_tools"], {"wordpress_scan": "discovery_only"})
        for case in manifest["cases"]:
            if case["tool"] in expected:
                with self.subTest(case=case["id"]):
                    self.assertLessEqual(case["timeout_seconds"], 60)
                    self.assertTrue(any(
                        "{target_alias}" in arg or "{workspace_path}" in arg
                        for arg in case["command"]
                    ))

    def test_batch_one_workspace_cases_remain_under_read_only_fixture_root(self):
        manifest = load_manifest()
        cases = {case["id"]: case for case in manifest["cases"]}
        expected = {
            "brakeman_local_rails_sql_injection_fixture",
            "trivy_local_terraform_misconfiguration_fixture",
            "mobsfscan_local_android_source_fixture",
            "gobuster_local_known_route_discovery",
        }
        for case_id in expected:
            case = cases[case_id]
            self.assertEqual(
                case["workspace_fixture"],
                "tests/tool_runtime_lab/fixtures/source-audit",
            )
            self.assertIn("{workspace_path}", " ".join(case["command"]))

    def test_batch_one_scanner_commands_handle_output_and_finding_exit_codes(self):
        cases = {case["id"]: case for case in load_manifest()["cases"]}
        self.assertIn("--accessible", cases["rustscan_local_http_port_discovery"]["command"])
        wapiti = cases["wapiti_local_bounded_web_scan"]["command"]
        self.assertEqual(wapiti[wapiti.index("-o") + 1], "/tmp/wapiti-report.txt")
        self.assertIn(3, cases["brakeman_local_rails_sql_injection_fixture"]["accepted_exit_codes"])
        self.assertEqual(cases["droopescan_local_drupal_fingerprint"]["expected_output_regex"], "(?i)(Scan finished|No interesting urls found)")
        self.assertIn("Open [0-9.]+:80", cases["rustscan_local_http_port_discovery"]["expected_output_regex"])
        self.assertIn("/reflect?q=oposite", " ".join(cases["whatwaf_local_waf_fingerprint"]["command"]))
        self.assertEqual(cases["dirhunt_local_route_discovery"]["expected_output_regex"], "(?i)(/api/|/assets/)")

    def test_openapi_fixture_contains_a_generatable_query_parameter_example(self):
        import inspect
        from scripts.run_tool_runtime_lab import create_web_fixture
        source = inspect.getsource(create_web_fixture)
        self.assertIn('"name":"limit","in":"query"', source)
        self.assertIn('"example":1', source)

    def test_web_fixture_returns_not_found_for_unknown_paths(self):
        import inspect
        from scripts.run_tool_runtime_lab import create_web_fixture
        source = inspect.getsource(create_web_fixture)
        self.assertIn('status_code = 404', source)
        self.assertIn('path == "/api/"', source)
        self.assertIn('path == "/assets/"', source)
        self.assertIn('self.send_response(status_code)', source)
        self.assertIn('elif path == "/":', source)

    def test_web_fixture_exposes_local_api_and_cms_routes(self):
        import inspect
        from scripts.run_tool_runtime_lab import create_web_fixture
        source = inspect.getsource(create_web_fixture)
        for route in ("/openapi.json", "/wp/wp-login.php", "/wp/wp-json/",
                      "/drupal/CHANGELOG.txt"):
            self.assertIn(route, source)

    def test_legacy_hosted_tool_runtime_fixes_are_explicitly_packaged(self):
        root = Path(__file__).resolve().parents[1]
        dockerfile = (root / "tools_service/Dockerfile").read_text(encoding="utf-8")
        inventory = (root / "tools_service/check_image_inventory.py").read_text(encoding="utf-8")
        final_stage = dockerfile.split("FROM python:3.14-slim", 2)[-1]

        self.assertIn("libxml-writer-perl", final_stage)
        self.assertIn("perl -MXML::Writer", final_stage)

        self.assertIn("9b3e87c5c144d1bd3e3b04f335bc5a33f5c8d4ce", dockerfile)
        self.assertIn("/opt/dnsrecon-venv/bin/dnsrecon", dockerfile)
        self.assertIn("COPY --from=builder /opt/dnsrecon-venv /opt/dnsrecon-venv", final_stage)

        self.assertIn("7d61a537e2c2f9b794c0ce7f94f6a5c4f059bbd4", dockerfile)
        self.assertIn("cement>=2.10,<2.10.99", dockerfile)
        self.assertIn("/usr/local/bin/droopescan --help", dockerfile)

        self.assertIn('exec /opt/toolsenv/bin/python3 "/opt/tools/graphql-cop/graphql-cop.py" "$@"', dockerfile)
        self.assertIn("termcolor PySocks", dockerfile)
        self.assertIn("/usr/local/bin/graphql-cop --help", dockerfile)

        self.assertIn("tldextract==3.4.4", dockerfile)
        self.assertIn("COPY --from=builder /opt/altdns-venv /opt/altdns-venv", final_stage)
        self.assertIn('"wpscan": ["--version"]', inventory)

    def test_enum4linux_upstream_dependencies_and_samba_clients_are_installed_in_the_correct_stage(self):
        dockerfile = (Path(__file__).resolve().parents[1] / "tools_service/Dockerfile").read_text(encoding="utf-8")
        builder_and_final = dockerfile.split("FROM python:3.14-slim AS builder", 1)[1]
        builder_stage, final_stage = builder_and_final.split("FROM python:3.14-slim", 1)

        self.assertIn("clone --depth 1 --branch v1.3.10 https://github.com/cddmp/enum4linux-ng.git", builder_stage)
        self.assertIn("-r /opt/tools/enum4linux-ng/requirements.txt", builder_stage)
        self.assertIn("uv pip check --python /opt/toolsenv/bin/python", builder_stage)
        self.assertIn("from impacket import nmb, smb, smbconnection, smb3; from ldap3 import Server, Connection, DSA; import yaml", builder_stage)
        self.assertNotIn("enum4linux-ng --help", builder_stage)

        self.assertIn("smbclient", final_stage)
        self.assertIn("samba-common-bin", final_stage)
        self.assertIn("for dependency in nmblookup net rpcclient smbclient; do", final_stage)
        self.assertIn('command -v "$dependency"', final_stage)
        self.assertIn("COPY --from=builder /opt/toolsenv /opt/toolsenv", final_stage)
        self.assertIn("from ldap3 import Server, Connection, DSA; import yaml", final_stage)
        self.assertIn("/usr/local/bin/enum4linux-ng --help >/dev/null", final_stage)

    def test_final_tools_image_keeps_the_go_runtime_required_by_gosec(self):
        dockerfile = Path(__file__).resolve().parents[1] / "tools_service/Dockerfile"
        content = dockerfile.read_text(encoding="utf-8")
        final_stage = content.split("FROM python:3.14-slim", 2)[-1]
        self.assertIn("COPY --from=builder /usr/local/go /usr/local/go", final_stage)
        self.assertIn('ENV PATH="/opt/node24/bin:/usr/local/go/bin:${PATH}"', final_stage)
        self.assertIn("/usr/local/go/bin/go version", final_stage)

    def test_go_and_node_scanners_use_realistic_local_source_fixtures(self):
        manifest = load_manifest()
        cases = {case["tool"]: case for case in manifest["cases"]}
        go_case = cases["go_code_scan"]
        node_case = cases["node_code_scan"]
        self.assertEqual(go_case["binary"], "gosec")
        self.assertIn("G202", go_case["expected_output_regex"])
        self.assertEqual(go_case["required_exit_code"], 1)
        self.assertEqual(node_case["binary"], "njsscan")
        self.assertIn("--json", node_case["command"])
        self.assertTrue(any("node" in arg for arg in node_case["command"]))
        go_source = Path(__file__).resolve().parent / "tool_runtime_lab/fixtures/source-audit/go/main.go"
        node_source = Path(__file__).resolve().parent / "tool_runtime_lab/fixtures/source-audit/node/index.js"
        self.assertIn("db.Query(query)", go_source.read_text(encoding="utf-8"))
        self.assertIn("req.query.code", node_source.read_text(encoding="utf-8"))
        self.assertTrue({"go_code_scan", "node_code_scan"}.issubset(
            validate_manifest(manifest)["tested_tools"]
        ))

    def test_secret_scanners_use_dummy_credentials_without_live_verification(self):
        manifest = load_manifest()
        cases = {case["tool"]: case for case in manifest["cases"]}
        gitleaks = cases["secret_scan"]
        trufflehog = cases["verified_secret_scan"]
        self.assertEqual(gitleaks["binary"], "gitleaks")
        self.assertIn("--redact=100", gitleaks["command"])
        self.assertIn("--no-git", gitleaks["command"])
        self.assertEqual(gitleaks["required_exit_code"], 1)
        self.assertEqual(trufflehog["binary"], "trufflehog")
        self.assertIn("--no-verification", trufflehog["command"])
        self.assertIn("--no-update", trufflehog["command"])
        self.assertTrue(all("dummy_aws_credential" in case["id"] for case in (gitleaks, trufflehog)))
        self.assertTrue(gitleaks["generate_aws_dummy_credentials"])
        self.assertTrue(trufflehog["generate_aws_dummy_credentials"])
        self.assertTrue(gitleaks["sensitive_output"])
        self.assertTrue(trufflehog["sensitive_output"])
        fixture_path = Path(__file__).resolve().parent / "tool_runtime_lab/fixtures/source-audit/secrets/dummy-credentials.env"
        fixture_template = fixture_path.read_text(encoding="utf-8")
        self.assertIn("__OPOSITE_GENERATED_AWS_ACCESS_KEY_ID__", fixture_template)
        self.assertIn("__OPOSITE_GENERATED_AWS_SECRET_ACCESS_KEY__", fixture_template)
        self.assertNotIn("AKIA", fixture_template)
        self.assertTrue({"secret_scan", "verified_secret_scan"}.issubset(
            validate_manifest(manifest)["tested_tools"]
        ))

    def test_required_finding_exit_code_must_match_to_pass(self):
        manifest = load_manifest()
        case = next(item for item in manifest["cases"] if item["tool"] == "secret_scan")
        self.assertTrue(case_result_passed(case, 1, True))
        self.assertFalse(case_result_passed(case, 0, True))
        self.assertFalse(case_result_passed(case, 1, False))
        case["required_exit_code"] = 2
        with self.assertRaisesRegex(ValueError, "required_exit_code must be included"):
            validate_manifest(manifest)

    def test_generated_aws_test_credentials_match_scanner_patterns(self):
        access_key_id, secret_access_key = generate_dummy_aws_credentials()
        self.assertRegex(access_key_id, r"^AKIA[A-Z2-7]{16}$")
        self.assertEqual(len(secret_access_key), 40)
        self.assertGreaterEqual(len(set(secret_access_key)), 20)
        self.assertEqual(len({generate_dummy_aws_credentials()[0] for _ in range(20)}), 20)

    def test_dynamic_credential_fixture_is_staged_and_cleaned_without_mutating_source(self):
        case = next(
            item for item in load_manifest()["cases"]
            if item["id"] == "trufflehog_unverified_dummy_aws_credential_fixture"
        )
        source = Path(__file__).resolve().parent / "tool_runtime_lab/fixtures/source-audit"
        source_template = (source / "secrets/dummy-credentials.env").read_text(encoding="utf-8")
        temporary, staged = materialize_workspace_fixture(case, source)
        try:
            staged_text = (staged / "secrets/dummy-credentials.env").read_text(encoding="utf-8")
            self.assertNotIn("__OPOSITE_GENERATED_AWS_ACCESS_KEY_ID__", staged_text)
            self.assertNotIn("__OPOSITE_GENERATED_AWS_SECRET_ACCESS_KEY__", staged_text)
            self.assertRegex(staged_text, r"AKIA[A-Z2-7]{16}")
            self.assertNotEqual(staged, source)
            self.assertEqual((source / "secrets/dummy-credentials.env").read_text(encoding="utf-8"), source_template)
            self.assertIsNotNone(temporary)
        finally:
            temporary.cleanup()

    def test_sensitive_scanner_output_is_not_written_to_runtime_report(self):
        excerpt = safe_output_excerpt({"sensitive_output": True}, "AWS key AKIA123")
        self.assertNotIn("AKIA", excerpt)
        self.assertIn("withheld", excerpt)

    def test_workspace_fixture_cannot_escape_fixture_root(self):
        manifest = load_manifest()
        case = next(item for item in manifest["cases"] if item["tool"] == "python_code_scan")
        case["workspace_fixture"] = "../../README.md"
        with self.assertRaisesRegex(ValueError, "invalid or missing workspace fixture"):
            validate_manifest(manifest)

    def test_scanner_findings_may_use_documented_nonzero_exit_codes(self):
        manifest = load_manifest()
        coverage = validate_manifest(manifest)
        self.assertIn("python_code_scan", coverage["tested_tools"])
        case = next(item for item in manifest["cases"] if item["tool"] == "python_code_scan")
        case["accepted_exit_codes"] = [1]
        with self.assertRaisesRegex(ValueError, "including 0"):
            validate_manifest(manifest)

    def test_dnsx_resolves_only_the_internal_docker_alias(self):
        manifest = load_manifest()
        case = next(item for item in manifest["cases"] if item["id"] == "dnsx_internal_alias_resolution")
        self.assertEqual(case["tool"], "dns_toolkit_scan")
        self.assertEqual(case["binary"], "dnsx")
        self.assertEqual(case["command"][-1], "{workspace_path}/dns/domains.txt")
        self.assertEqual(case["workspace_fixture"], "tests/tool_runtime_lab/fixtures/source-audit")
        self.assertIn("juice-shop", case["expected_output_regex"])
        self.assertIn("dns_toolkit_scan", validate_manifest(manifest)["tested_tools"])
        self.assertNotIn("dns_toolkit_scan", validate_manifest(manifest)["pending_tools"])

    def test_dnsx_uses_read_only_fixture_for_internal_dns_resolution(self):
        manifest = load_manifest()
        case = next(item for item in manifest["cases"] if item["id"] == "dnsx_internal_alias_resolution")
        fixture = Path(__file__).resolve().parent / "tool_runtime_lab/fixtures/source-audit/dns/domains.txt"
        self.assertEqual(fixture.read_text(encoding="utf-8").strip(), "juice-shop")
        self.assertIn("-l", case["command"])
        self.assertEqual(case["binary"], "dnsx")
        self.assertIn("dns_toolkit_scan", validate_manifest(manifest)["tested_tools"])

    def test_dnsx_uses_only_the_docker_embedded_internal_resolver(self):
        manifest = load_manifest()
        case = next(item for item in manifest["cases"] if item["id"] == "dnsx_internal_alias_resolution")
        resolver_index = case["command"].index("-r")
        self.assertEqual(case["command"][resolver_index + 1], "127.0.0.11:53")
        self.assertIn("dns_toolkit_scan", validate_manifest(manifest)["tested_tools"])

    def test_http_scanners_can_use_both_a_local_target_and_fixture_wordlist(self):
        manifest = load_manifest()
        cases = {case["id"]: case for case in manifest["cases"]}
        for case_id in ("ffuf_known_route_discovery", "nuclei_local_custom_http_template"):
            with self.subTest(case=case_id):
                case = cases[case_id]
                self.assertTrue(any("{target_alias}" in arg for arg in case["command"]))
                self.assertTrue(any("{workspace_path}" in arg for arg in case["command"]))
                self.assertTrue(case["workspace_fixture"].startswith("tests/tool_runtime_lab/fixtures/"))
        self.assertIn("directory_scan", validate_manifest(manifest)["tested_tools"])
        self.assertIn("vuln_scan", validate_manifest(manifest)["tested_tools"])

    def test_web_fixture_crawlers_and_javascript_scanners_use_compatible_inputs(self):
        cases = {case["id"]: case for case in load_manifest()["cases"]}
        self.assertEqual(load_manifest()["profiles"]["web_fixture"]["target_alias"], "web-fixture.test")
        spider = cases["gospider_local_same_origin_crawl"]
        self.assertEqual(
            spider["command"],
            ["gospider", "-s", "http://{target_alias}/", "-d", "1", "--debug"],
        )
        for case_id in (
            "linkfinder_local_javascript_endpoint_discovery",
            "secretfinder_local_javascript_secret_patterns",
        ):
            with self.subTest(case=case_id):
                command = cases[case_id]["command"]
                self.assertIn("http://{target_alias}/assets/app.js", command)
        whatwaf = cases["whatwaf_local_waf_fingerprint"]
        self.assertIn("--skip-update", whatwaf["command"])

    def test_target_alias_accepts_dns_names_and_rejects_malformed_labels(self):
        manifest = load_manifest()
        manifest["profiles"]["web_fixture"]["target_alias"] = "web-fixture.test"
        validate_manifest(manifest)
        manifest["profiles"]["web_fixture"]["target_alias"] = "web..fixture.test"
        with self.assertRaisesRegex(ValueError, "Invalid or missing target alias"):
            validate_manifest(manifest)

    def test_manifest_is_valid_against_the_real_registry(self):
        manifest = load_manifest()
        coverage = validate_manifest(manifest)
        fully_verified_cases = {
            case["tool"] for case in manifest["cases"]
            if case.get("verification_scope", "full") == "full"
        }
        self.assertEqual(coverage["tested_tools"], fully_verified_cases)
        self.assertEqual(coverage["partial_tools"], {"wordpress_scan": "discovery_only"})
        self.assertTrue(coverage["tested_tools"].issubset(coverage["registered_tools"]))

    def test_every_registered_tool_is_accounted_for_as_tested_or_pending(self):
        coverage = validate_manifest(load_manifest())
        registered = set(coverage["registered_tools"])
        self.assertEqual(registered, coverage["tested_tools"] | coverage["pending_tools"])
        self.assertFalse(coverage["tested_tools"] & coverage["pending_tools"])

    def test_paused_tools_are_never_claimed_as_verified(self):
        coverage = validate_manifest(load_manifest())
        self.assertFalse(coverage["paused_tools"] & coverage["catalogue_verified_tools"])
        self.assertEqual(coverage["catalogue_verified_tools"], coverage["tested_tools"] - coverage["paused_tools"])

    def test_new_registry_tools_cannot_be_silently_untracked(self):
        manifest = load_manifest()
        manifest["cases"] = [
            case for case in manifest["cases"]
            if case["tool"] in {"port_scan", "tech_scan", "probe_scan"}
        ]
        manifest["unverified_tools"] = ["future_tool"]
        registry_text = """
_REGISTRY = {"port_scan": None, "tech_scan": None, "probe_scan": None, "future_tool": None}
_BINARY_NAMES = {"port_scan": "nmap", "tech_scan": "whatweb", "probe_scan": "httpx", "future_tool": "future-tool"}
_PAUSED_TOOLS = set()
"""
        with tempfile.TemporaryDirectory() as temp_dir:
            registry_path = Path(temp_dir) / "registry.py"
            registry_path.write_text(registry_text, encoding="utf-8")
            manifest["unverified_tools"] = ["future_tool"]
            validate_manifest(manifest, registry_path)
            manifest["unverified_tools"] = []
            with self.assertRaisesRegex(ValueError, "coverage mismatch"):
                validate_manifest(manifest, registry_path)

    def test_each_case_invokes_the_registry_binary(self):
        manifest = load_manifest()
        binaries, _ = registry_inventory()
        for case in manifest["cases"]:
            with self.subTest(case=case["id"]):
                self.assertEqual(case["binary"], binaries[case["tool"]])
                self.assertEqual(case["command"][0], case["binary"])

    def test_tool_executable_with_dot_suffix_is_not_mistaken_for_external_host(self):
        manifest = load_manifest()
        testssl = next(case for case in manifest["cases"] if case["id"] == "testssl_local_tls_protocol_audit")
        self.assertEqual(testssl["command"][0], "testssl.sh")
        self.assertIn("tls_scan", validate_manifest(manifest)["tested_tools"])
    def test_a_case_cannot_be_repointed_at_an_external_target(self):
        manifest = load_manifest()
        manifest["cases"][1]["command"].append("example.com")
        with self.assertRaisesRegex(ValueError, "non-lab network destination"):
            validate_manifest(manifest)

    def test_terminal_color_codes_are_removed_before_output_matching(self):
        raw = "http://juice-shop:3000 [\x1b[32m200\x1b[0m] [\x1b[36mOWASP Juice Shop\x1b[0m]"
        normalized = normalize_terminal_output(raw)
        self.assertIn("[200]", normalized)
        self.assertIn("[OWASP Juice Shop]", normalized)



    def test_zap_runtime_cases_use_dedicated_worker_and_isolated_juice_shop(self):
        manifest = load_manifest()
        coverage = validate_manifest(manifest)
        self.assertEqual(
            manifest["tool_images"]["zap_worker"],
            {
                "image": "oposite-zap-tools:lab",
                "dockerfile": "tools_service/Dockerfile.zap",
                "max_concurrent": 1,
            },
        )
        self.assertEqual(
            manifest["profiles"]["juice_shop_zap"]["tool_image"],
            "zap_worker",
        )
        cases = {case["id"]: case for case in manifest["cases"]}
        baseline = cases["zap_local_juice_shop_passive_baseline"]
        active = cases["zap_local_juice_shop_bounded_active_scan"]
        self.assertEqual(baseline["tool"], "zap_scan")
        self.assertEqual(active["tool"], "dom_webapp_scan")
        self.assertEqual(baseline["profile"], "juice_shop_zap")
        self.assertEqual(active["profile"], "juice_shop_zap")
        self.assertIn("http://{target_alias}:3000", " ".join(baseline["command"]))
        self.assertIn("http://{target_alias}:3000", " ".join(active["command"]))
        self.assertIn("-m 2", " ".join(active["command"]))
        self.assertNotIn("-j", baseline["command"])
        zap_dockerfile = (Path(__file__).resolve().parents[1] / "tools_service/Dockerfile.zap").read_text(encoding="utf-8")
        self.assertIn("test -f /zap/plugin/spider-release-0.21.0.zap", zap_dockerfile)
        self.assertIn("find /zap/plugin", zap_dockerfile)
        self.assertIn("network-*.zap", zap_dockerfile)
        self.assertNotIn("addoninstall network", zap_dockerfile)
        self.assertNotIn("/root/.ZAP/plugin", zap_dockerfile)
        self.assertNotIn("addoninstall api", zap_dockerfile)
        self.assertNotIn("-addoninstall spider", zap_dockerfile)
        for case in (baseline, active):
            self.assertNotIn("--autooff", case["command"])
            self.assertIn("-z", case["command"])
            self.assertIn("-silent", case["command"])
            self.assertIn("-d", case["command"])
        self.assertIn("-T 2", " ".join(baseline["command"]))
        self.assertIn("Using the Automation Framework", baseline["expected_output_regex"])
        self.assertIn("FAIL-NEW:", active["expected_output_regex"])
        self.assertIn("WARN-NEW:", active["expected_output_regex"])
        self.assertNotIn("(?i)(WARN-NEW|FAIL-NEW|PASS|ALERT|scan complete)", active["expected_output_regex"])
        self.assertEqual(active["timeout_seconds"], 380)
        self.assertTrue({"zap_scan", "dom_webapp_scan"}.issubset(coverage["tested_tools"]))
        self.assertTrue({"zap_scan", "dom_webapp_scan"}.isdisjoint(coverage["pending_tools"]))
        self.assertEqual(len(manifest["cases"]), 77)
        self.assertEqual(len(coverage["tested_tools"]), 75)
        self.assertEqual(len(manifest["unverified_tools"]), 81)

    def test_manifest_rejects_unknown_auxiliary_tool_image_reference(self):
        import copy

        manifest = load_manifest()
        altered = copy.deepcopy(manifest)
        altered["profiles"]["juice_shop_zap"]["tool_image"] = "missing-worker"
        with self.assertRaisesRegex(ValueError, "unknown tool image"):
            validate_manifest(altered)

    def test_manifest_rejects_auxiliary_dockerfiles_outside_the_repository(self):
        import copy

        manifest = load_manifest()
        altered = copy.deepcopy(manifest)
        altered["tool_images"]["zap_worker"]["dockerfile"] = "../outside/Dockerfile"
        with self.assertRaisesRegex(ValueError, "stay inside the repository"):
            validate_manifest(altered)

    def test_multiple_isolated_target_profiles_are_supported(self):
        manifest = load_manifest()
        manifest["profiles"]["juice_shop_secondary"] = {
            "target_alias": "juice-shop-secondary",
            "ready_url": "http://{target_alias}:3000/",
        }
        case = dict(manifest["cases"][0])
        case["id"] = "nmap_secondary_lab"
        case["profile"] = "juice_shop_secondary"
        case["command"] = list(case["command"])
        case["command"][-1] = "{target_alias}"
        manifest["cases"].append(case)
        coverage = validate_manifest(manifest)
        self.assertIn("port_scan", coverage["tested_tools"])

    def test_smb_fixture_uses_tools_virtualenv_python(self):
        # Impacket is installed in /opt/toolsenv, not the final image's system Python.
        self.assertIn('"/opt/toolsenv/bin/python" if fixture_type in {"smb", "websocket"}', Path("scripts/run_tool_runtime_lab.py").read_text(encoding="utf-8"))

    def test_smb_fixture_uses_standard_port_with_minimal_bind_capability(self):
        script = Path("scripts/run_tool_runtime_lab.py").read_text(encoding="utf-8")
        self.assertIn("listenPort=445", script)
        self.assertIn('"--cap-add=NET_BIND_SERVICE"', script)
        self.assertIn('"--cap-drop=ALL"', script)
        case = next(item for item in load_manifest()["cases"] if item["id"] == "enum4linux_local_smb_share_enum")
        self.assertEqual(case["command"], ["enum4linux-ng", "-A", "{target_alias}"])

    def test_second_web_and_dns_batch_has_real_local_cases(self):
        manifest = load_manifest()
        expected = {
            "spider_scan", "js_endpoint_scan", "js_secret_scan", "robots_scan",
            "cms_scan", "cors_scan", "waf_bypass_scan", "dns_scan",
            "dnssec_scan", "exposed_files_scan", "redirect_scan",
        }
        coverage = validate_manifest(manifest)
        self.assertTrue(expected.issubset(coverage["tested_tools"]))
        cases = {case["tool"]: case for case in manifest["cases"]}
        web_tools = {"spider_scan", "js_endpoint_scan", "js_secret_scan", "robots_scan", "cms_scan", "waf_bypass_scan", "exposed_files_scan"}
        for tool in expected:
            expected_profile = "web_fixture" if tool in web_tools else "juice_shop_http"
            self.assertEqual(cases[tool]["profile"], expected_profile)
            self.assertIn("{target_alias}", " ".join(cases[tool]["command"]))

    def test_web_fixture_is_local_and_has_deterministic_scan_markers(self):
        manifest = load_manifest()
        profile = manifest["profiles"]["web_fixture"]
        self.assertEqual(profile["image"], "tools_image")
        self.assertEqual(profile["fixture_type"], "web")
        self.assertEqual(profile["ready_url"], "http://{target_alias}:8081/")
        fixture = create_web_fixture()
        try:
            source = (Path(fixture.name) / "server.py").read_text(encoding="utf-8")
            self.assertIn("Disallow: /admin", source)
            self.assertIn("googleApiKey", source)
            self.assertIn('path.startswith("/.git/")', source)
            self.assertIn("public.git", Path(__file__).resolve().parents[1].joinpath("scripts/run_tool_runtime_lab.py").read_text(encoding="utf-8"))
            self.assertIn('path == "/search"', source)
            self.assertIn('path == "/reflect"', source)
            self.assertIn('path == "/sqli"', source)
            self.assertIn("sqlite3.connect", source)
            self.assertIn('("0.0.0.0", 80)', source)
            compile(source, "server.py", "exec")
            runner = Path(__file__).resolve().parents[1] / "scripts/run_tool_runtime_lab.py"
            runner_text = runner.read_text(encoding="utf-8")
            self.assertIn('if fixture_type in {"smb", "web", "hydra", "ssh", "rdp"}:', runner_text)
            self.assertIn('"--cap-add=NET_BIND_SERVICE"', runner_text)
        finally:
            fixture.cleanup()

    def test_third_web_batch_has_real_parameter_xss_and_sqli_cases(self):
        manifest = load_manifest()
        expected = {"param_scan", "xss_scan", "sqli_scan"}
        coverage = validate_manifest(manifest)
        self.assertTrue(expected.issubset(coverage["tested_tools"]))
        cases = {case["tool"]: case for case in manifest["cases"]}
        self.assertEqual(cases["param_scan"]["profile"], "web_fixture")
        self.assertEqual(cases["xss_scan"]["profile"], "web_fixture")
        self.assertEqual(cases["sqli_scan"]["profile"], "web_fixture")
        self.assertIn("/search", " ".join(cases["param_scan"]["command"]))
        self.assertIn("/reflect", " ".join(cases["xss_scan"]["command"]))
        self.assertIn("/sqli?id=1", " ".join(cases["sqli_scan"]["command"]))

    def test_tool_launchers_use_their_installed_python_and_valid_entrypoints(self):
        dockerfile = Path(__file__).resolve().parents[1] / "tools_service/Dockerfile"
        content = dockerfile.read_text(encoding="utf-8")
        self.assertIn("/opt/toolsenv/bin/python3 /opt/tools/linkfinder/linkfinder.py", content)
        self.assertIn("/opt/toolsenv/bin/python3 /opt/tools/secretfinder/SecretFinder.py", content)
        self.assertIn("requests-file", content)
        self.assertIn("uv pip install --python /opt/toolsenv/bin/python --no-cache requests-file", content)
        self.assertIn("from requests_file import FileAdapter", content)
        self.assertIn("/opt/tools/whatwaf/whatwaf", content)
        self.assertIn("cd /opt/tools/whatwaf", content)
        self.assertIn("cp -a /opt/tools/whatwaf/content/files/. /root/.whatwaf/files/", content)
        self.assertIn("cp -a /opt/tools/whatwaf/content/plugins/. /root/.whatwaf/plugins/", content)
        self.assertIn("cp -a /opt/tools/whatwaf/content/tampers/. /root/.whatwaf/tampers/", content)
        self.assertIn("COPY --from=builder /root/.whatwaf /home/oposite/.whatwaf", content)
        self.assertIn("workdir=$(mktemp -d /tmp/oposite-cmseek.", content)
        self.assertIn("/usr/local/bin/linkfinder -h", content)
        self.assertIn("/usr/local/bin/secretfinder -h", content)
        self.assertIn("/usr/local/bin/whatwaf -h", content)

    def test_gospider_uses_and_cleans_a_writable_temporary_output_directory(self):
        adapter = (Path(__file__).resolve().parents[1] / "engine/adapters/gospider_adapter.py").read_text(encoding="utf-8")
        self.assertIn("tempfile.TemporaryDirectory(prefix=\"oposite_gospider_\")", adapter)
        self.assertIn('"-o", output_dir', adapter)

    def test_generated_service_fixture_scripts_are_valid_python(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        def fake_openssl(command, **kwargs):
            Path(command[command.index("-keyout") + 1]).write_text("test-key")
            Path(command[command.index("-out") + 1]).write_text("test-cert")
            return SimpleNamespace(returncode=0, stderr="")

        fixtures = []
        try:
            with patch("scripts.run_tool_runtime_lab.subprocess.run", side_effect=fake_openssl):
                fixtures.append(create_tls_fixture())
            fixtures.extend((create_smtp_fixture(), create_ftp_fixture(), create_smb_fixture(), create_whois_fixture(), create_web_fixture()))
            for fixture in fixtures:
                with self.subTest(fixture=fixture.name):
                    source = (Path(fixture.name) / "server.py").read_text(encoding="utf-8")
                    compile(source, "server.py", "exec")
        finally:
            for fixture in fixtures:
                fixture.cleanup()

    def test_protocol_runtime_cases_use_supported_local_arguments(self):
        manifest = load_manifest()
        cases = {case["id"]: case for case in manifest["cases"]}
        self.assertIn("127.0.0.11:53", cases["dnsx_internal_alias_resolution"]["command"])
        self.assertIn("127.0.0.11:53", cases["naabu_internal_tcp_connect_port_3000"]["command"])
        self.assertNotIn("--regular", cases["sslyze_local_certificate_and_tls_audit"]["command"])
        self.assertIn("--certinfo", cases["sslyze_local_certificate_and_tls_audit"]["command"])
        self.assertIn("NET_RAW", cases["nmap_ftp_service_fingerprint"]["capabilities"])
        dockerfile = Path(__file__).resolve().parents[1] / "tools_service/Dockerfile"
        self.assertIn("exec /opt/toolsenv/bin/python3", dockerfile.read_text(encoding="utf-8"))
    def test_whois_profile_uses_local_synthetic_registration_service(self):
        manifest = load_manifest()
        profile = manifest["profiles"]["whois_fixture"]
        case = next(item for item in manifest["cases"] if item["id"] == "whois_local_synthetic_record")
        self.assertEqual(profile["fixture_type"], "whois")
        self.assertEqual(case["binary"], "whois")
        self.assertIn("4343", case["command"])
        self.assertIn("Registrar", case["expected_output_regex"])
        self.assertIn("whois_scan", validate_manifest(manifest)["tested_tools"])
    def test_tls_profile_uses_ephemeral_local_fixture(self):
        manifest = load_manifest()
        profile = manifest["profiles"]["tls_fixture"]
        self.assertEqual(profile["image"], "tools_image")
        self.assertEqual(profile["fixture_type"], "tls")
        self.assertEqual(profile["ready_url"], "http://{target_alias}:8081/")
        self.assertTrue({"quick_tls_scan", "cert_scan"}.issubset(
            validate_manifest(manifest)["tested_tools"]
        ))

    def test_smtp_fixture_is_local_and_uses_synthetic_usernames(self):
        manifest = load_manifest()
        profile = manifest["profiles"]["smtp_fixture"]
        case = next(item for item in manifest["cases"] if item["id"] == "smtp_user_enum_local_vrfy_fixture")
        self.assertEqual(profile["image"], "tools_image")
        self.assertEqual(profile["fixture_type"], "smtp")
        self.assertEqual(case["binary"], "smtp-user-enum")
        self.assertIn("{target_alias}", case["command"])
        self.assertIn("{workspace_path}/smtp/users.txt", case["command"])
        users = Path(__file__).resolve().parent / "tool_runtime_lab/fixtures/source-audit/smtp/users.txt"
        self.assertEqual(users.read_text(encoding="utf-8").splitlines(), ["root", "admin", "oposite-unknown"])
        self.assertIn("smtp_enum_scan", validate_manifest(manifest)["tested_tools"])

    def test_ftp_and_smb_profiles_use_only_local_mock_services(self):
        manifest = load_manifest()
        for profile_id, fixture_type in (("ftp_fixture", "ftp"), ("smb_fixture", "smb")):
            with self.subTest(profile=profile_id):
                profile = manifest["profiles"][profile_id]
                self.assertEqual(profile["image"], "tools_image")
                self.assertEqual(profile["fixture_type"], fixture_type)
                self.assertEqual(profile["ready_url"], f"http://{{target_alias}}:8081/")
        self.assertIn("smb_scan", validate_manifest(manifest)["tested_tools"])
        self.assertIn("port_scan", validate_manifest(manifest)["tested_tools"])

    def test_profile_readiness_url_must_use_only_its_lab_alias(self):
        manifest = load_manifest()
        manifest["profiles"]["juice_shop_http"]["ready_url"] = "http://example.com:3000/"
        with self.assertRaisesRegex(ValueError, "safe HTTP readiness URL"):
            validate_manifest(manifest)

    def test_only_allowlisted_case_capabilities_are_accepted(self):
        manifest = load_manifest()
        manifest["cases"][0]["capabilities"] = ["NET_RAW"]
        validate_manifest(manifest)
        manifest["cases"][0]["capabilities"] = ["SYS_ADMIN"]
        with self.assertRaisesRegex(ValueError, "unsupported or duplicate"):
            validate_manifest(manifest)

    def test_duplicate_case_capabilities_are_rejected(self):
        manifest = load_manifest()
        manifest["cases"][0]["capabilities"] = ["NET_RAW", "NET_RAW"]
        with self.assertRaisesRegex(ValueError, "unsupported or duplicate"):
            validate_manifest(manifest)

    def test_timed_out_case_container_is_force_removed(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        with patch("scripts.run_tool_runtime_lab.docker") as docker_mock:
            docker_mock.side_effect = [
                SimpleNamespace(returncode=0, stderr=""),
                SimpleNamespace(returncode=0, stderr=""),
            ]
            self.assertIsNone(cleanup_case_container("isolated-lab-semgrep"))
            self.assertEqual(docker_mock.call_count, 2)
            self.assertEqual(docker_mock.call_args_list[1].args[0], ["rm", "-f", "isolated-lab-semgrep"])

    def test_final_image_help_probes_cover_registered_hosted_binaries(self):
        from tools_service.check_image_inventory import RUNTIME_HELP_PROBES
        binaries, paused = registry_inventory()
        self.assertTrue(set(RUNTIME_HELP_PROBES).issubset(set(binaries.values())))
        self.assertTrue(set(RUNTIME_HELP_PROBES).isdisjoint(paused))
        for binary, args in RUNTIME_HELP_PROBES.items():
            with self.subTest(binary=binary):
                self.assertTrue(args)
                self.assertTrue(all(isinstance(arg, str) and arg for arg in args))
                self.assertFalse(any("{" in arg or "}" in arg for arg in args))

    def test_dependency_scan_uses_a_synthetic_offline_osv_database(self):
        import json
        import zipfile

        case = next(
            item for item in load_manifest()["cases"]
            if item["id"] == "osv_scanner_offline_synthetic_dependency"
        )
        source = Path(__file__).resolve().parents[1] / case["workspace_fixture"]
        temporary, staged = materialize_workspace_fixture(case, source)
        try:
            package_lock = json.loads((staged / "package-lock.json").read_text(encoding="utf-8"))
            self.assertEqual(package_lock["packages"]["node_modules/oposite-lab-vulnerable"]["version"], "1.0.0")
            database = staged / "osv-cache" / "osv-scalibr" / "npm" / "all.zip"
            with zipfile.ZipFile(database) as archive:
                advisory = json.loads(archive.read("OPOSITE-LAB-OSV-0001.json"))
            self.assertEqual(advisory["id"], "OPOSITE-LAB-OSV-0001")
            self.assertEqual(advisory["affected"][0]["package"]["name"], "oposite-lab-vulnerable")

            args = docker_case_args(
                case, "tools:lab", "isolated-net", case["command"], staged,
            )
            self.assertIn("--offline", args)
            self.assertIn(
                "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/workspace/osv-cache", args
            )
            mount = args[args.index("--mount") + 1]
            self.assertTrue(mount.endswith(",dst=/workspace,readonly"))
            self.assertEqual(args[-len(case["command"]):], case["command"])
            self.assertEqual(case["required_exit_code"], 1)
        finally:
            temporary.cleanup()

    def test_case_cleanup_failure_is_reported_only_if_container_remains(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        with patch("scripts.run_tool_runtime_lab.docker") as docker_mock:
            docker_mock.side_effect = [
                SimpleNamespace(returncode=0, stderr=""),
                SimpleNamespace(returncode=1, stderr="daemon refused removal"),
                SimpleNamespace(returncode=0, stderr=""),
            ]
            self.assertEqual(
                cleanup_case_container("isolated-lab-semgrep"),
                "daemon refused removal",
            )

    def test_nmap_case_receives_only_its_declared_capability(self):
        case = {"capabilities": ["NET_RAW"]}
        args = docker_case_args(case, "tools:lab", "isolated-net", ["nmap", "-sT"])
        self.assertEqual(args.count("--cap-add"), 1)
        self.assertEqual(args[args.index("--cap-add") + 1], "NET_RAW")
        self.assertEqual(args[args.index("--cap-drop") + 1], "ALL")
        self.assertIn("no-new-privileges", args)

    def test_batch_three_expands_to_72_distinct_tools(self):
        manifest = load_manifest()
        coverage = validate_manifest(manifest)
        self.assertEqual(len(manifest["cases"]), 77)
        self.assertEqual(len(coverage["tested_tools"]), 75)
        self.assertEqual(len(manifest["unverified_tools"]), 81)
        expected = {
            "ssti_scan", "graphql_scan", "xxe_scan", "joomla_scan", "api_scan",
            "ad_scan", "subdomain_permutation_scan", "iam_risk_scan", "git_scan",
            "cmdi_scan", "nosqli_scan", "screenshot_scan", "jwt_scan",
            "reflected_param_scan",
        }
        self.assertTrue(expected.issubset(coverage["tested_tools"]))

    def test_kxss_case_uses_explicit_local_stdin(self):
        manifest = load_manifest()
        case = next(item for item in manifest["cases"] if item["id"] == "kxss_local_reflected_parameter_stdin")
        self.assertEqual(case["binary"], "kxss")
        self.assertIn("{target_alias}", case["stdin"])

    def test_jwt_case_uses_synthetic_none_algorithm_token(self):
        manifest = load_manifest()
        profile = manifest["profiles"]["jwt_fixture"]
        case = next(item for item in manifest["cases"] if item["id"] == "jwt_tool_synthetic_none_algorithm_token")
        self.assertIn(".eyJ", profile["target_alias"])
        self.assertEqual(case["command"][1], "{target_alias}")

    def test_web_fixture_has_dedicated_graphql_xml_and_joomla_routes(self):
        import inspect
        source = inspect.getsource(create_web_fixture)
        for route in ("/graphql", "/xml", "/joomla/", "/ssti", "/cmdi"):
            self.assertIn(route, source)

    def test_binary_mismatch_is_rejected(self):
        manifest = load_manifest()
        manifest["cases"][0]["binary"] = "curl"
        manifest["cases"][0]["command"][0] = "curl"
        with self.assertRaisesRegex(ValueError, "Binary mismatch"):
            validate_manifest(manifest)


    def test_batch_three_adds_seven_more_distinct_tools(self):
        manifest = load_manifest()
        coverage = validate_manifest(manifest)
        self.assertEqual(len(manifest["cases"]), 77)
        self.assertEqual(len(coverage["tested_tools"]), 75)
        self.assertEqual(len(manifest["unverified_tools"]), 81)
        expected = {
            "bruteforce_scan", "hash_crack_scan", "ssh_audit_scan",
            "websocket_scan", "k8s_compliance_scan", "rdp_scan", "vpn_scan",
        }
        self.assertTrue(expected.issubset(coverage["tested_tools"]))

    def test_local_only_cases_are_allowlisted(self):
        manifest = load_manifest()
        case = next(item for item in manifest["cases"] if item["id"] == "kube_bench_local_container_scope_audit")
        self.assertTrue(case["local_only"])
        manifest["cases"][-1]["local_only"] = True
        with self.assertRaisesRegex(ValueError, "not allowlisted"):
            validate_manifest(manifest)

    def test_hydra_fixture_has_only_synthetic_default_credentials(self):
        import inspect
        source = inspect.getsource(create_hydra_fixture)
        self.assertIn("admin:admin", source)
        self.assertIn("OPOSITE-LAB", source)

    def test_ssh_websocket_and_rdp_fixtures_are_disposable(self):
        import inspect
        for factory, expected in (
            (create_ssh_fixture, "paramiko.Transport"),
            (create_websocket_fixture, "websockets.serve"),
            (create_rdp_fixture, "3389"),
        ):
            self.assertIn(expected, inspect.getsource(factory))



    def test_ssrfmap_gets_only_a_writable_log_file_and_disposable_loot_directory(self):
        import tempfile

        case = next(item for item in load_manifest()["cases"] if item["id"] == "ssrfmap_local_file_read_fixture")
        self.assertTrue(case["writable_log_file"])
        fixture = Path(__file__).resolve().parents[1] / case["workspace_fixture"]
        temporary, staged = materialize_workspace_fixture(case, fixture)
        try:
            log_file = staged / "ssrfmap" / "SSRFmap.log"
            self.assertTrue(log_file.is_file())
            self.assertEqual(log_file.stat().st_mode & 0o777, 0o666)
            args = docker_case_args(case, "tools:lab", "isolated-net", ["ssrfmap", "-h"], staged)
            self.assertIn("--read-only", args)
            self.assertIn(f"type=bind,src={log_file.resolve()},dst=/opt/tools/ssrfmap/SSRFmap.log", args)
            self.assertIn("/opt/tools/ssrfmap/loot:rw,noexec,nosuid,size=32m,mode=1777", args)
        finally:
            temporary.cleanup()

    def test_ssrfmap_and_wpscan_receive_required_runtime_dependencies_and_cache(self):
        dockerfile = (Path(__file__).resolve().parents[1] / "tools_service/Dockerfile").read_text(encoding="utf-8")
        self.assertIn("exec /opt/toolsenv/bin/python3 /opt/tools/ssrfmap/ssrfmap.py", dockerfile)
        self.assertIn("/usr/local/bin/ssrfmap --help >/dev/null", dockerfile)
        case = {"tool": "wordpress_scan"}
        args = docker_case_args(case, "tools:lab", "isolated-net", ["wpscan", "--version"])
        self.assertIn("/home/oposite/.cache/wpscan/cache:rw,noexec,nosuid,size=32m", args)
        self.assertIn("HOME=/home/oposite", args)

    def test_tool_specific_runtime_support_is_bounded(self):
        runner = Path("scripts/run_tool_runtime_lab.py").read_text(encoding="utf-8")
        dockerfile = Path("tools_service/Dockerfile").read_text(encoding="utf-8")
        manifest = load_manifest()
        kube = next(item for item in manifest["cases"] if item["binary"] == "kube-bench")
        self.assertIn("/home/oposite/.local/share/hashcat/sessions", runner)
        self.assertTrue(kube["local_only"])
        self.assertTrue(kube["run_as_root"])
        self.assertIn("packageJson.dependencies.axios = \"1.22.0\"", dockerfile)
        self.assertIn("packageJson.dependencies.express = \"4.21.2\"", dockerfile)
        self.assertIn('"follow-redirects": "1.16.2"', dockerfile)
        self.assertIn('"form-data": "4.0.6"', dockerfile)
        for dependency_pin in (
            '"body-parser": "1.20.9"',
            'cookie: "0.7.2"',
            '"path-to-regexp": "0.1.13"',
            '"proxy-addr": "2.0.8"',
            'qs: "6.16.1"',
            'send: "0.19.0"',
            '"serve-static": "1.16.0"',
        ):
            self.assertIn(dependency_pin, dockerfile)
        self.assertIn("npm install --no-audit --no-fund", dockerfile)
        self.assertIn("npm prune --omit=dev --no-audit --no-fund", dockerfile)
        self.assertIn(
            "npm ls --omit=dev axios express body-parser cookie follow-redirects "
            "form-data path-to-regexp proxy-addr qs send serve-static",
            dockerfile,
        )
        self.assertIn("cpan -T Encoding::BER", dockerfile)
        self.assertIn("kube-bench-config", dockerfile)
        self.assertIn("git", dockerfile)

if __name__ == "__main__":
    unittest.main()
