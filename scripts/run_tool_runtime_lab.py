#!/usr/bin/env python3
"""Run OPOSITE executables against disposable, isolated Docker lab targets."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import ast
import hashlib
import json
import re
import secrets
import shutil
import string
import subprocess
import tempfile
import sys
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from threading import Semaphore
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tests/tool_runtime_lab/manifest.json"
REGISTRY = ROOT / "engine/registry.py"
DEFAULT_REPORT = ROOT / "artifacts/tool-runtime-lab-results.json"
ALLOWED_CASE_CAPABILITIES = frozenset({"NET_RAW"})
DEFAULT_BATCH_SIZE = 20
DEFAULT_WORKERS = 10
MAX_BATCH_SIZE = 20
MAX_WORKERS = 10
TARGET_READY_WORKERS = 5


class LabError(RuntimeError):
    pass


def _literal_dict(tree: ast.Module, name: str) -> ast.Dict:
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            if isinstance(node.value, ast.Dict):
                return node.value
    raise ValueError(f"Could not find literal {name} in engine/registry.py")


def registry_inventory(path: Path = REGISTRY) -> tuple[dict[str, str | None], set[str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    binary_dict = _literal_dict(tree, "_BINARY_NAMES")
    binaries: dict[str, str | None] = {}
    for key, value in zip(binary_dict.keys, binary_dict.values):
        if isinstance(key, ast.Constant) and isinstance(key.value, str) and isinstance(value, ast.Constant):
            if value.value is None or isinstance(value.value, str):
                binaries[key.value] = value.value
            else:
                raise ValueError(f"Invalid binary mapping for {key.value}")
    registered = {
        key.value for key in _literal_dict(tree, "_REGISTRY").keys
        if isinstance(key, ast.Constant) and isinstance(key.value, str)
    }
    paused: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "_PAUSED_TOOLS" for t in node.targets):
            if isinstance(node.value, (ast.Set, ast.List, ast.Tuple)):
                paused = {x.value for x in node.value.elts if isinstance(x, ast.Constant) and isinstance(x.value, str)}
            break
    missing = registered - binaries.keys()
    if not registered or missing:
        raise ValueError(f"Registry/binary inventory mismatch; missing mappings: {sorted(missing)}")
    return {name: binaries[name] for name in sorted(registered)}, paused


def load_manifest(path: Path = MANIFEST) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Manifest root must be an object")
    return value


def catalogue_unverified_tools(coverage: dict[str, Any]) -> set[str]:
    """Return registered tools without a full real-lab case or partial-only check."""
    return set(coverage["registered_tools"]) - set(coverage["catalogue_verified_tools"]) - set(coverage["partial_tools"])

def validate_manifest(data: dict[str, Any], registry_path: Path = REGISTRY) -> dict[str, Any]:
    if data.get("schema_version") != 1:
        raise ValueError("Unsupported tool-lab manifest schema")
    if not all(isinstance(data.get(k), str) and data[k] for k in ("tool_image", "target_image")):
        raise ValueError("Manifest must declare tool_image and target_image")
    profiles, cases = data.get("profiles"), data.get("cases")
    if not isinstance(profiles, dict) or not profiles or not isinstance(cases, list) or not cases:
        raise ValueError("Manifest must contain one or more target profiles and at least one case")
    tool_images = data.get("tool_images", {})
    if not isinstance(tool_images, dict):
        raise ValueError("Manifest tool_images must be an object")
    for image_id, image_config in tool_images.items():
        if not isinstance(image_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,30}", image_id):
            raise ValueError("Tool image IDs must contain only letters, numbers, underscores, or hyphens")
        if not isinstance(image_config, dict):
            raise ValueError(f"Tool image {image_id} must be an object")
        image_name = image_config.get("image")
        if not isinstance(image_name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}", image_name):
            raise ValueError(f"Tool image {image_id} must declare a valid Docker image tag")
        dockerfile = image_config.get("dockerfile")
        if not isinstance(dockerfile, str) or not dockerfile:
            raise ValueError(f"Tool image {image_id} must declare a Dockerfile path")
        dockerfile_path = Path(dockerfile)
        if dockerfile_path.is_absolute() or ".." in dockerfile_path.parts:
            raise ValueError(f"Tool image {image_id} Dockerfile must stay inside the repository")
        resolved_dockerfile = (ROOT / dockerfile_path).resolve()
        try:
            resolved_dockerfile.relative_to(ROOT.resolve())
        except ValueError as exc:
            raise ValueError(f"Tool image {image_id} Dockerfile must stay inside the repository") from exc
        if not resolved_dockerfile.is_file():
            raise ValueError(f"Tool image {image_id} Dockerfile does not exist")
        max_concurrent = image_config.get("max_concurrent", MAX_WORKERS)
        if isinstance(max_concurrent, bool) or not isinstance(max_concurrent, int) or not 1 <= max_concurrent <= MAX_WORKERS:
            raise ValueError(f"Tool image {image_id} max_concurrent must be between 1 and {MAX_WORKERS}")
    binaries, paused = registry_inventory(registry_path)
    aliases: set[str] = set()
    for profile_id, profile in profiles.items():
        if not isinstance(profile_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,30}", profile_id):
            raise ValueError("Target profile IDs must contain only letters, numbers, underscores, or hyphens")
        if not isinstance(profile, dict):
            raise ValueError(f"Target profile {profile_id} must be an object")
        alias = profile.get("target_alias")
        if not isinstance(alias, str) or not re.fullmatch(r"(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*", alias):
            raise ValueError(f"Invalid or missing target alias in profile {profile_id}")
        if alias in aliases:
            raise ValueError(f"Duplicate target alias: {alias}")
        aliases.add(alias)
        worker_image_id = profile.get("tool_image", "default")
        if not isinstance(worker_image_id, str) or (worker_image_id != "default" and worker_image_id not in tool_images):
            raise ValueError(f"Profile {profile_id} references an unknown tool image")
        profile_image = profile.get("image", data["target_image"])
        if profile_image == "tools_image":
            if profile.get("fixture_type") not in {"tls", "smtp", "ftp", "smb", "whois", "web", "hydra", "ssh", "websocket", "rdp"}:
                raise ValueError(f"Profile {profile_id} may use the local tools image only for approved disposable fixture types")
        elif not isinstance(profile_image, str) or "@sha256:" not in profile_image:
            raise ValueError(f"Profile {profile_id} must use a digest-pinned target image")
        ready_url = profile.get("ready_url", f"http://{{target_alias}}:3000/")
        match = re.fullmatch(r"https?://\{target_alias\}:([1-9][0-9]{0,4})/?", ready_url) if isinstance(ready_url, str) else None
        if not match or int(match.group(1)) > 65535:
            raise ValueError(f"Profile {profile_id} must define a safe HTTP readiness URL using only its target alias")
    ids: set[str] = set()
    covered: set[str] = set()
    partial_tools: dict[str, str] = {}
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("Each test case must be an object")
        cid, tool, binary, profile_id, pattern = (
            case.get(k) for k in ("id", "tool", "binary", "profile", "expected_output_regex")
        )
        if not all(isinstance(v, str) and v for v in (cid, tool, binary, profile_id, pattern)):
            raise ValueError("Each case requires id, tool, binary, profile and expected_output_regex")
        if cid in ids:
            raise ValueError(f"Duplicate case id: {cid}")
        ids.add(cid)
        if tool not in binaries:
            raise ValueError(f"Case {cid} points to an unknown tool: {tool}")
        if binaries[tool] != binary:
            raise ValueError(f"Binary mismatch for {tool}: manifest={binary}, registry={binaries[tool]}")
        profile = profiles.get(profile_id)
        alias = profile.get("target_alias") if isinstance(profile, dict) else None
        if not isinstance(alias, str) or not re.fullmatch(r"(?=.{1,253}\Z)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*", alias):
            raise ValueError(f"Invalid or missing target alias in profile {profile_id}")
        command = case.get("command")
        if not isinstance(command, list) or not command or any(not isinstance(x, str) or not x for x in command):
            raise ValueError(f"Case {cid} has an invalid command array")
        stdin_value = case.get("stdin")
        if stdin_value is not None and not isinstance(stdin_value, str):
            raise ValueError(f"Case {cid} stdin must be a string when supplied")
        uses_target_alias = any("{target_alias}" in x for x in command) or (
            isinstance(stdin_value, str) and "{target_alias}" in stdin_value
        )
        uses_workspace_path = any("{workspace_path}" in x for x in command) or (
            isinstance(stdin_value, str) and "{workspace_path}" in stdin_value
        )
        local_only = case.get("local_only", False)
        if not isinstance(local_only, bool):
            raise ValueError(f"Case {cid} local_only must be true or false")
        if local_only and tool not in {"k8s_compliance_scan"}:
            raise ValueError(f"Case {cid} is not allowlisted for local-only execution")
        workspace_fixture = case.get("workspace_fixture")
        if command[0] != binary or not (uses_target_alias or uses_workspace_path or local_only):
            raise ValueError(f"Case {cid} must invoke its registered binary against exactly one lab target or workspace fixture")
        workspace_path: Path | None = None
        if uses_workspace_path:
            if not isinstance(workspace_fixture, str) or not workspace_fixture:
                raise ValueError(f"Case {cid} must declare a workspace_fixture")
            relative_fixture = Path(workspace_fixture)
            fixture_root = (ROOT / "tests/tool_runtime_lab/fixtures").resolve()
            workspace_path = (ROOT / relative_fixture).resolve()
            if (
                relative_fixture.is_absolute()
                or ".." in relative_fixture.parts
                or not workspace_path.is_dir()
            ):
                raise ValueError(f"Case {cid} has an invalid or missing workspace fixture")
            try:
                workspace_path.relative_to(fixture_root)
            except ValueError as exc:
                raise ValueError(f"Case {cid} workspace fixture must remain under tests/tool_runtime_lab/fixtures") from exc
        elif workspace_fixture is not None:
            raise ValueError(f"Case {cid} declares a workspace fixture but does not use it")
        writable_workspace = case.get("writable_workspace", False)
        if not isinstance(writable_workspace, bool):
            raise ValueError(f"Case {cid} writable_workspace must be true or false")
        if writable_workspace and (
            tool not in {"hash_crack_scan", "subdomain_permutation_scan"}
            or not isinstance(workspace_fixture, str)
        ):
            raise ValueError(f"Case {cid} may use a writable workspace only for the isolated Hashcat or Altdns fixture")
        writable_log_file = case.get("writable_log_file", False)
        if not isinstance(writable_log_file, bool) or (
            writable_log_file and (tool != "ssrf_scan" or not isinstance(workspace_fixture, str))
        ):
            raise ValueError(f"Case {cid} may use a writable log file only for the SSRFmap workspace fixture")
        expected_output_file = case.get("expected_output_file")
        if expected_output_file is not None:
            if (
                not isinstance(expected_output_file, str)
                or expected_output_file != "/workspace/altdns/permutations.txt"
                or "\\" in expected_output_file
                or ".." in expected_output_file.split("/")
                or tool != "subdomain_permutation_scan"
                or not writable_workspace
            ):
                raise ValueError(f"Case {cid} has an unsafe or unsupported expected_output_file")
        synthetic_osv_database = case.get("synthetic_osv_database", False)
        if not isinstance(synthetic_osv_database, bool) or (
            synthetic_osv_database
            and (tool != "dependency_scan" or not isinstance(workspace_fixture, str) or not uses_workspace_path or writable_workspace)
        ):
            raise ValueError(f"Case {cid} may use a synthetic offline OSV database only for a read-only dependency-scan workspace fixture")
        generated_aws_credentials = case.get("generate_aws_dummy_credentials", False)
        if not isinstance(generated_aws_credentials, bool):
            raise ValueError(f"Case {cid} generate_aws_dummy_credentials must be true or false")
        if generated_aws_credentials and (
            tool not in {"secret_scan", "verified_secret_scan"}
            or not isinstance(workspace_fixture, str)
        ):
            raise ValueError(f"Case {cid} may generate dummy AWS credentials only for a workspace secret-scanner fixture")
        sensitive_output = case.get("sensitive_output", False)
        if not isinstance(sensitive_output, bool) or (
            sensitive_output and tool not in {"secret_scan", "verified_secret_scan"}
        ):
            raise ValueError(f"Case {cid} may suppress output only for secret-scanner tools")
        accepted_exit_codes = case.get("accepted_exit_codes", [0])
        if (
            not isinstance(accepted_exit_codes, list)
            or not accepted_exit_codes
            or any(isinstance(code, bool) or not isinstance(code, int) or not 0 <= code <= 255 for code in accepted_exit_codes)
            or len(accepted_exit_codes) != len(set(accepted_exit_codes))
            or 0 not in accepted_exit_codes
        ):
            raise ValueError(f"Case {cid} accepted_exit_codes must be unique exit codes including 0")
        required_exit_code = case.get("required_exit_code")
        if required_exit_code is not None and (
            isinstance(required_exit_code, bool)
            or not isinstance(required_exit_code, int)
            or required_exit_code not in accepted_exit_codes
        ):
            raise ValueError(f"Case {cid} required_exit_code must be included in accepted_exit_codes")
        capabilities = case.get("capabilities", [])
        if (
            not isinstance(capabilities, list)
            or any(not isinstance(x, str) for x in capabilities)
            or len(capabilities) != len(set(capabilities))
            or not set(capabilities).issubset(ALLOWED_CASE_CAPABILITIES)
        ):
            raise ValueError(f"Case {cid} requests an unsupported or duplicate Linux capability")
        external_url_pattern = r"https?://|\b(?:\d{1,3}\.){3}\d{1,3}\b"
        hostname_pattern = r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"
        if any(
            "{target_alias}" not in x
            and "{workspace_path}" not in x
            and x != "127.0.0.11:53"
            and (
                re.search(external_url_pattern, x)
                or ("/" not in x and re.fullmatch(hostname_pattern, x) is not None)
            )
            for x in command[1:]
        ):
            raise ValueError(f"Case {cid} includes a non-lab network destination")
        if isinstance(stdin_value, str) and (
            "{target_alias}" not in stdin_value
            and "{workspace_path}" not in stdin_value
            and re.search(external_url_pattern, stdin_value)
        ):
            raise ValueError(f"Case {cid} stdin includes a non-lab network destination")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"Case {cid} has invalid expected_output_regex: {exc}") from exc
        timeout = case.get("timeout_seconds", 90)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or not 1 <= timeout <= 600:
            raise ValueError(f"Case {cid} timeout_seconds must be from 1 to 600")
        verification_scope = case.get("verification_scope", "full")
        if verification_scope not in {"full", "discovery_only"}:
            raise ValueError(f"Case {cid} has an unsupported verification_scope")
        if verification_scope == "discovery_only":
            if tool != "wordpress_scan":
                raise ValueError(f"Case {cid} may use discovery_only scope only for WPScan")
            partial_tools[tool] = verification_scope
        else:
            covered.add(tool)

    pending_list = data.get("unverified_tools")
    if not isinstance(pending_list, list) or any(not isinstance(x, str) or not x for x in pending_list):
        raise ValueError("Manifest must explicitly list every tool that does not yet have a real lab case")
    pending = set(pending_list)
    if len(pending) != len(pending_list):
        raise ValueError("Manifest unverified_tools contains duplicate tool IDs")
    if covered & pending:
        raise ValueError(f"Tools cannot be both tested and unverified: {sorted(covered & pending)}")
    unknown = pending - binaries.keys()
    missing = set(binaries) - (covered | pending)
    if unknown or missing:
        raise ValueError(f"Manifest tool coverage mismatch; unknown={sorted(unknown)}, unassigned={sorted(missing)}")
    return {
        "registered_tools": binaries,
        "paused_tools": paused,
        "tested_tools": covered,
        "catalogue_verified_tools": covered - paused,
        "partial_tools": partial_tools,
        "pending_tools": pending,
    }


def docker(args: list[str], timeout: int = 180, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["docker", *args], cwd=ROOT, capture_output=True, text=True, input=input_text, timeout=timeout, check=False
        )
    except FileNotFoundError as exc:
        raise LabError("Docker CLI not found. Install Docker Desktop/Engine with Linux containers enabled.") from exc
    except subprocess.TimeoutExpired as exc:
        raise LabError(f"Docker command timed out: {' '.join(args)}") from exc


def generate_dummy_aws_credentials() -> tuple[str, str]:
    """Create disposable AWS-shaped strings; never use them against a real account."""
    access_key_id = "AKIA" + "".join(
        secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16)
    )
    secret_access_key = "".join(
        secrets.choice(string.ascii_letters + string.digits + "/+") for _ in range(40)
    )
    return access_key_id, secret_access_key


def materialize_workspace_fixture(
    case: dict[str, Any], workspace_path: Path | None
) -> tuple[Any | None, Path | None]:
    """Stage disposable fixture copies for generated secrets and tools needing writable input."""
    needs_copy = bool(
        case.get("generate_aws_dummy_credentials") or case.get("writable_workspace")
        or case.get("writable_log_file") or case.get("synthetic_osv_database")
    )
    if not needs_copy:
        return None, workspace_path
    if workspace_path is None:
        raise LabError(f"Case {case['id']} requires a workspace fixture")
    temporary = tempfile.TemporaryDirectory(prefix="oposite-lab-fixture-")
    staged_workspace = Path(temporary.name) / "workspace"
    try:
        shutil.copytree(workspace_path, staged_workspace)
        if case.get("writable_workspace") and case.get("tool") == "hash_crack_scan":
            writable_dir = staged_workspace / "hashcat"
            potfile = writable_dir / "potfile"
            if not writable_dir.is_dir() or not potfile.is_file():
                raise LabError(f"Case {case['id']} is missing the Hashcat writable fixture")
            writable_dir.chmod(0o777)
            potfile.chmod(0o666)
        elif case.get("writable_workspace") and case.get("tool") == "subdomain_permutation_scan":
            output_file = staged_workspace / "altdns" / "permutations.txt"
            if not output_file.parent.is_dir():
                raise LabError(f"Case {case['id']} is missing the Altdns output directory")
            output_file.touch(exist_ok=True)
            output_file.chmod(0o666)
        if case.get("writable_log_file") and case.get("tool") == "ssrf_scan":
            log_file = staged_workspace / "ssrfmap" / "SSRFmap.log"
            log_file.parent.mkdir(parents=True, exist_ok=True)
            log_file.touch(exist_ok=True)
            log_file.chmod(0o666)
        if case.get("synthetic_osv_database"):
            database_dir = staged_workspace / "osv-cache" / "osv-scalibr" / "npm"
            database_dir.mkdir(parents=True, exist_ok=True)
            advisory = {
                "id": "OPOSITE-LAB-OSV-0001",
                "published": "2027-01-01T00:00:00Z",
                "modified": "2027-01-01T00:00:00Z",
                "summary": "Synthetic dependency vulnerability used only by the isolated OPOSITE runtime lab.",
                "affected": [{
                    "package": {"ecosystem": "npm", "name": "oposite-lab-vulnerable"},
                    "ranges": [{
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                    }],
                }],
            }
            database_zip = database_dir / "all.zip"
            with zipfile.ZipFile(database_zip, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("OPOSITE-LAB-OSV-0001.json", json.dumps(advisory))
        if case.get("generate_aws_dummy_credentials"):
            credentials_file = staged_workspace / "secrets" / "dummy-credentials.env"
            content = credentials_file.read_text(encoding="utf-8")
            access_placeholder = "__OPOSITE_GENERATED_AWS_ACCESS_KEY_ID__"
            secret_placeholder = "__OPOSITE_GENERATED_AWS_SECRET_ACCESS_KEY__"
            if access_placeholder not in content or secret_placeholder not in content:
                raise LabError(f"Case {case['id']} fixture is missing generated credential placeholders")
            access_key_id, secret_access_key = generate_dummy_aws_credentials()
            content = content.replace(access_placeholder, access_key_id)
            content = content.replace(secret_placeholder, secret_access_key)
            credentials_file.write_text(content, encoding="utf-8")
        return temporary, staged_workspace
    except Exception:
        temporary.cleanup()
        raise


def case_result_passed(case: dict[str, Any], exit_code: int, output_matched: bool) -> bool:
    """Apply normal accepted exits plus an optional exact finding/result exit code."""
    if exit_code not in case.get("accepted_exit_codes", [0]) or not output_matched:
        return False
    required_exit_code = case.get("required_exit_code")
    return required_exit_code is None or exit_code == required_exit_code


def safe_output_excerpt(case: dict[str, Any], output: str) -> str:
    """Never put generated credential scan output in CI artifacts."""
    if case.get("sensitive_output"):
        return "[redacted: secret scanner output withheld]"
    return output[-5000:]


def normalize_terminal_output(value: str) -> str:
    """Remove ANSI control sequences before checking expected scanner output."""
    return re.sub(r"\x1B\[[0-?]*[ -/]*[@-~]", "", value)


def docker_case_args(
    case: dict[str, Any],
    image: str,
    network: str,
    command: list[str],
    workspace_path: Path | str | None = None,
    container_name: str | None = None,
    zap_log_path: Path | str | None = None,
    zap_jvm_path: Path | str | None = None,
) -> list[str]:
    """Build a bounded scanner container command with explicitly scoped fixture permissions."""
    args = ["run"]
    if (
        not case.get("expected_output_file")
        or str(case.get("expected_output_file", "")).startswith("/workspace/")
    ):
        args.append("--rm")
    if container_name:
        args.extend(["--name", container_name])
    home = (
        "/home/oposite" if case.get("tool") == "wordpress_scan"
        else "/home/zap" if case.get("tool") in {"zap_scan", "dom_webapp_scan"}
        else "/tmp"
    )
    args.extend([
        "--network", network, "--read-only",
        "--tmpfs", (
            "/tmp:rw,nosuid,size=256m,mode=1777"
            if case.get("tool") in {"zap_scan", "dom_webapp_scan"}
            else "/tmp:rw,noexec,nosuid,size=128m"
        ),
        "--memory", "1g", "--pids-limit", "256",
        "--env", f"HOME={home}", "--env", "XDG_CONFIG_HOME=/tmp/.config",
        "--cap-drop", "ALL",
    ])
    if case.get("synthetic_osv_database"):
        args.extend(["--env", "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/workspace/osv-cache"])
    if case.get("tool") == "wordpress_scan":
        # Preserve the image-baked WPScan database while allowing its runtime cache to be written.
        args.extend(["--tmpfs", "/home/oposite/.cache/wpscan/cache:rw,noexec,nosuid,size=32m"])
    if case.get("writable_log_file") and case.get("tool") == "ssrf_scan":
        if workspace_path is None:
            raise ValueError("SSRFmap writable log fixture requires a staged workspace")
        log_file = Path(workspace_path).resolve() / "ssrfmap" / "SSRFmap.log"
        if not log_file.is_file():
            raise ValueError("SSRFmap writable log fixture file is missing")
        args.extend([
            "--mount", f"type=bind,src={log_file},dst=/opt/tools/ssrfmap/SSRFmap.log",
            "--tmpfs", "/opt/tools/ssrfmap/loot:rw,noexec,nosuid,size=32m,mode=1777",
        ])
    for capability in case.get("capabilities", []):
        if capability not in ALLOWED_CASE_CAPABILITIES:
            raise ValueError(f"Unsupported Linux capability: {capability}")
        args.extend(["--cap-add", capability])
    if case.get("stdin") is not None:
        args.append("--interactive")
    if case.get("binary") == "hashcat":
        args.extend(["--tmpfs", "/home/oposite/.local/share/hashcat/sessions:rw,noexec,nosuid,size=32m,mode=1777"])
    if case.get("tool") in {"zap_scan", "dom_webapp_scan"}:
        # ZAP expects /zap as its working directory and reads a custom heap cap
        # from $HOME/.ZAP/.ZAP_JVM.properties. Keep the root image read-only.
        if zap_log_path is None or zap_jvm_path is None:
            raise ValueError("ZAP runtime cases require disposable log and JVM settings files")
        log_path = Path(zap_log_path).resolve()
        jvm_path = Path(zap_jvm_path).resolve()
        if not log_path.is_file() or not jvm_path.is_file():
            raise ValueError("ZAP runtime log or JVM settings fixture is missing")
        args.extend([
            "--tmpfs", "/home/zap:rw,nosuid,size=256m,mode=1777",
            "--tmpfs", "/home/zap/.ZAP:rw,nosuid,size=32m,mode=1777",
            "--workdir", "/zap",
            "--mount", f"type=bind,src={log_path},dst=/zap/zap.out",
            "--mount", f"type=bind,src={jvm_path},dst=/home/zap/.ZAP/.ZAP_JVM.properties,readonly",
        ])
    if case.get("run_as_root", False):
        if case.get("tool") != "k8s_compliance_scan" or not case.get("local_only", False):
            raise ValueError("Root execution is only permitted for the isolated kube-bench local fixture")
        args.extend(["--user", "0"])
    if workspace_path is not None:
        resolved_workspace = Path(workspace_path).resolve()
        mount_spec = f"type=bind,src={resolved_workspace},dst=/workspace"
        if not case.get("writable_workspace"):
            mount_spec += ",readonly"
        args.extend(["--mount", mount_spec])
    args.extend(["--security-opt", "no-new-privileges", image, *command])
    return args


def cleanup_case_container(container_name: str) -> str | None:
    """Stop a timed-out case container so it cannot pin the private lab network."""
    try:
        inspected = docker(["container", "inspect", container_name], 30)
        if inspected.returncode != 0:
            return None
        removed = docker(["rm", "-f", container_name], 60)
        if removed.returncode == 0:
            return None
        remaining = docker(["container", "inspect", container_name], 30)
        if remaining.returncode != 0:
            return None
        return removed.stderr.strip() or f"Container {container_name} still exists after forced removal."
    except LabError as exc:
        return str(exc)


def execute_case(case: dict[str, Any], profile: dict[str, Any], image: str, network: str) -> dict[str, Any]:
    workspace_fixture = case.get("workspace_fixture")
    workspace_path = (ROOT / workspace_fixture).resolve() if workspace_fixture else None
    command = [
        x.replace("{target_alias}", profile["target_alias"]).replace("{workspace_path}", "/workspace")
        for x in case["command"]
    ]
    safe_case_id = re.sub(r"[^A-Za-z0-9_.-]", "-", case["id"])[:32]
    case_digest = hashlib.sha256(case["id"].encode("utf-8")).hexdigest()[:8]
    container_name = f"{network}-{safe_case_id}-{case_digest}"
    started = time.monotonic()
    result_record: dict[str, Any]
    temporary_workspace: Any | None = None
    temporary_zap_log: tempfile.TemporaryDirectory | None = None
    zap_log_path: Path | None = None
    zap_jvm_path: Path | None = None
    try:
        temporary_workspace, workspace_path = materialize_workspace_fixture(case, workspace_path)
        if case.get("tool") in {"zap_scan", "dom_webapp_scan"}:
            temporary_zap_log = tempfile.TemporaryDirectory(prefix="oposite-zap-runtime-")
            zap_log_root = Path(temporary_zap_log.name)
            zap_log_root.chmod(0o755)
            zap_log_path = zap_log_root / "zap.out"
            zap_log_path.touch()
            zap_log_path.chmod(0o666)
            zap_jvm_path = zap_log_root / ".ZAP_JVM.properties"
            zap_jvm_path.write_text("-Xmx512m\n", encoding="utf-8")
            zap_jvm_path.chmod(0o644)
        input_text = case.get("stdin")
        if isinstance(input_text, str):
            input_text = input_text.replace("{target_alias}", profile["target_alias"]).replace("{workspace_path}", "/workspace")
        result = docker(
            docker_case_args(
                case, image, network, command, workspace_path, container_name,
                zap_log_path=zap_log_path, zap_jvm_path=zap_jvm_path,
            ),
            case.get("timeout_seconds", 90), input_text=input_text,
        )
        output = (result.stdout or "") + (result.stderr or "")
        if zap_log_path is not None and zap_log_path.is_file():
            zap_log = zap_log_path.read_text(encoding="utf-8", errors="replace")
            if zap_log:
                output += "\nZAP STARTUP LOG:\n" + zap_log[-12000:]
        expected_output_file = case.get("expected_output_file")
        if expected_output_file:
            if workspace_path is None or not expected_output_file.startswith("/workspace/"):
                raise LabError("Expected output files must be collected from a disposable writable workspace")
            relative_output = Path(expected_output_file.removeprefix("/workspace/"))
            copied_output = (workspace_path / relative_output).resolve()
            try:
                copied_output.relative_to(workspace_path.resolve())
            except ValueError as exc:
                raise LabError("Expected output path escaped the disposable workspace") from exc
            if not copied_output.is_file():
                raise LabError(
                    f"Expected tool output was not created in the disposable workspace: "
                    f"{relative_output}; tool output: {output[-2500:]}"
                )
            output += "\n" + copied_output.read_text(encoding="utf-8", errors="replace")
        normalized_output = normalize_terminal_output(output)
        matched = re.search(case["expected_output_regex"], normalized_output, re.I | re.M) is not None
        passed = case_result_passed(case, result.returncode, matched)
        reason = "" if passed else (
            f"Tool exited {result.returncode}" if result.returncode else "Expected result was not found"
        )
        result_record = {
            "id": case["id"], "tool": case["tool"], "binary": case["binary"],
            "status": "passed" if passed else "failed", "exit_code": result.returncode,
            "expected_output_matched": matched, "duration_seconds": round(time.monotonic() - started, 2),
            "output_excerpt": safe_output_excerpt(case, output), "reason": reason,
        }
    except (LabError, OSError, ValueError) as exc:
        diagnostic_output = ""
        if zap_log_path is not None and zap_log_path.is_file():
            try:
                diagnostic_output = zap_log_path.read_text(encoding="utf-8", errors="replace")
            except OSError as log_error:
                diagnostic_output = f"Could not read ZAP startup log: {log_error}"
        result_record = {
            "id": case["id"], "tool": case["tool"], "binary": case["binary"],
            "status": "failed", "expected_output_matched": False,
            "duration_seconds": round(time.monotonic() - started, 2),
            "output_excerpt": safe_output_excerpt(case, diagnostic_output[-12000:]),
            "reason": str(exc),
        }
    cleanup_error = cleanup_case_container(container_name)
    if temporary_workspace is not None:
        try:
            temporary_workspace.cleanup()
        except OSError as exc:
            cleanup_error = "; ".join(
                value for value in (cleanup_error, f"Temporary fixture cleanup failed: {exc}") if value
            )
    if temporary_zap_log is not None:
        try:
            temporary_zap_log.cleanup()
        except OSError as exc:
            cleanup_error = "; ".join(
                value for value in (cleanup_error, f"ZAP log fixture cleanup failed: {exc}") if value
            )
    if cleanup_error:
        result_record["status"] = "failed"
        result_record["cleanup_error"] = cleanup_error
        existing_reason = result_record.get("reason", "")
        result_record["reason"] = "; ".join(value for value in (existing_reason, cleanup_error) if value)
    return result_record

def create_tls_fixture() -> tempfile.TemporaryDirectory:
    """Create an ephemeral self-signed certificate and a local HTTPS fixture server."""
    temporary = tempfile.TemporaryDirectory(prefix="oposite-tls-fixture-")
    root = Path(temporary.name)
    root.chmod(0o755)
    generated = subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(root / "server.key"), "-out", str(root / "server.crt"),
            "-days", "1", "-nodes", "-subj", "/CN=oposite-tls-fixture",
        ],
        cwd=ROOT, capture_output=True, text=True, timeout=60, check=False,
    )
    if generated.returncode:
        temporary.cleanup()
        raise LabError(generated.stderr.strip() or "Could not create ephemeral TLS test certificate")
    (root / "server.key").chmod(0o644)
    (root / "server.crt").chmod(0o644)
    (root / "server.py").write_text(
        "import http.server, ssl, threading\n"
        "class Health(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self):\n"
        "  self.send_response(200); self.end_headers(); self.wfile.write(b'ready')\n"
        " def log_message(self, *args): pass\n"
        "threading.Thread(target=lambda: http.server.HTTPServer(('0.0.0.0',8081),Health).serve_forever(),daemon=True).start()\n"
        "server = http.server.HTTPServer(('0.0.0.0', 8443), http.server.SimpleHTTPRequestHandler)\n"
        "context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
        "context.load_cert_chain('/tls/server.crt', '/tls/server.key')\n"
        "server.socket = context.wrap_socket(server.socket, server_side=True)\n"
        "server.serve_forever()\n",
        encoding="utf-8",
    )
    return temporary


def create_smtp_fixture() -> tempfile.TemporaryDirectory:
    """Create a disposable SMTP VRFY fixture with synthetic users only."""
    temporary = tempfile.TemporaryDirectory(prefix="oposite-smtp-fixture-")
    root = Path(temporary.name)
    root.chmod(0o755)
    (root / "server.py").write_text(
        "import http.server, socketserver, threading\n"
        "class Health(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self):\n"
        "  self.send_response(200); self.end_headers(); self.wfile.write(b'ready')\n"
        " def log_message(self, *args): pass\n"
        "class SMTP(socketserver.StreamRequestHandler):\n"
        " def handle(self):\n"
        "  self.wfile.write(b'220 oposite-smtp-fixture ESMTP\\r\\n')\n"
        "  while True:\n"
        "   line = self.rfile.readline()\n"
        "   if not line: break\n"
        "   parts = line.decode('ascii', 'ignore').strip().split()\n"
        "   command = parts[0].upper() if parts else ''\n"
        "   user = parts[1] if len(parts) > 1 else ''\n"
        "   if command in ('EHLO', 'HELO'): response = b'250 oposite-smtp-fixture\\r\\n'\n"
        "   elif command == 'VRFY' and user in ('root', 'admin'): response = b'250 2.1.5 User exists\\r\\n'\n"
        "   elif command == 'VRFY': response = b'550 5.1.1 User unknown\\r\\n'\n"
        "   elif command == 'QUIT': self.wfile.write(b'221 2.0.0 Bye\\r\\n'); break\n"
        "   else: response = b'250 OK\\r\\n'\n"
        "   self.wfile.write(response)\n"
        "class Server(socketserver.ThreadingTCPServer): allow_reuse_address = True\n"
        "threading.Thread(target=lambda: http.server.HTTPServer(('0.0.0.0',8081),Health).serve_forever(),daemon=True).start()\n"
        "Server(('0.0.0.0',2525),SMTP).serve_forever()\n",
        encoding="utf-8",
    )
    return temporary


def create_ftp_fixture() -> tempfile.TemporaryDirectory:
    """Create a minimal disposable FTP control service with a synthetic banner."""
    temporary = tempfile.TemporaryDirectory(prefix="oposite-ftp-fixture-")
    root = Path(temporary.name)
    root.chmod(0o755)
    (root / "server.py").write_text(
        "import http.server, socketserver, threading\n"
        "class Health(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self):\n"
        "  self.send_response(200); self.end_headers(); self.wfile.write(b'ready')\n"
        " def log_message(self, *args): pass\n"
        "class FTP(socketserver.StreamRequestHandler):\n"
        " def handle(self):\n"
        "  self.wfile.write(b'220 (vsFTPd 3.0.3)\\r\\n')\n"
        "  while True:\n"
        "   line = self.rfile.readline()\n"
        "   if not line: break\n"
        "   cmd = line.decode('ascii', 'ignore').strip().upper()\n"
        "   if cmd.startswith('SYST'): response = b'215 UNIX Type: L8\\r\\n'\n"
        "   elif cmd.startswith('FEAT'): response = b'211-Features\\r\\n UTF8\\r\\n211 End\\r\\n'\n"
        "   elif cmd.startswith('USER'): response = b'331 Please specify the password.\\r\\n'\n"
        "   elif cmd.startswith('PASS'): response = b'530 Login incorrect.\\r\\n'\n"
        "   elif cmd.startswith('QUIT'): self.wfile.write(b'221 Goodbye.\\r\\n'); break\n"
        "   else: response = b'200 OK\\r\\n'\n"
        "   self.wfile.write(response)\n"
        "class Server(socketserver.ThreadingTCPServer): allow_reuse_address = True\n"
        "threading.Thread(target=lambda: http.server.HTTPServer(('0.0.0.0',8081),Health).serve_forever(),daemon=True).start()\n"
        "Server(('0.0.0.0',2121),FTP).serve_forever()\n",
        encoding="utf-8",
    )
    return temporary


def create_web_fixture() -> tempfile.TemporaryDirectory:
    """Create deterministic HTTP, reflection, parameter, SQLi and exposed-Git fixtures."""
    temporary = tempfile.TemporaryDirectory(prefix="oposite-web-fixture-")
    root = Path(temporary.name)
    root.chmod(0o755)
    bare_repo = root / "public.git"
    worktree = root / "git-source"
    subprocess.run(["git", "init", "--bare", "--initial-branch=main", str(bare_repo)], check=True, capture_output=True, text=True)
    subprocess.run(["git", "init", "--initial-branch=main", str(worktree)], check=True, capture_output=True, text=True)
    subprocess.run(["git", "-C", str(worktree), "config", "user.name", "OPOSITE Lab"], check=True)
    subprocess.run(["git", "-C", str(worktree), "config", "user.email", "lab@oposite.invalid"], check=True)
    (worktree / "fixture.txt").write_text("OPOSITE disposable exposed repository fixture\\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(worktree), "add", "fixture.txt"], check=True)
    subprocess.run(["git", "-C", str(worktree), "commit", "-m", "OPOSITE disposable fixture"], check=True, capture_output=True, text=True)
    subprocess.run(["git", "-C", str(worktree), "remote", "add", "origin", str(bare_repo)], check=True)
    subprocess.run(["git", "-C", str(worktree), "push", "origin", "main"], check=True, capture_output=True, text=True)
    subprocess.run(["git", "--git-dir", str(bare_repo), "update-server-info"], check=True, capture_output=True, text=True)
    (root / "server.py").write_text(
        """import http.server, sqlite3, threading
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

database = sqlite3.connect(":memory:", check_same_thread=False)
database.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
database.executemany("INSERT INTO items (id, name) VALUES (?, ?)", [(1, "fixture-one"), (2, "fixture-two")])
database.commit()

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        params = parse_qs(parsed.query, keep_blank_values=True)
        status_code = 200
        if path == "/robots.txt":
            body = b"User-agent: *\\nDisallow: /admin\\n"
            content_type = "text/plain"
        elif path == "/assets/app.js":
            body = b'const apiEndpoint = "/api/v1/users"; const googleApiKey = "AIza' + b'A' * 35 + b'";'
            content_type = "application/javascript"
        elif path.startswith("/.git/"):
            relative = unquote(path[len("/.git/"):])
            repo_root = Path("/tls/public.git").resolve()
            file_path = (repo_root / relative).resolve()
            if file_path.is_file() and file_path.is_relative_to(repo_root):
                body = file_path.read_bytes()
                content_type = "application/octet-stream"
            else:
                body = b"not found"
                content_type = "text/plain"
                status_code = 404
        elif path == "/admin":
            body = b"OPOSITE disposable admin route\\n"
            content_type = "text/plain"
        elif path == "/api/":
            body = b"OPOSITE disposable API directory"
            content_type = "text/plain"
        elif path == "/assets/":
            body = b"OPOSITE disposable assets directory"
            content_type = "text/plain"
        elif path == "/ssti":
            value = params.get("name", [""])[0]
            body = ("template-result:" + value.replace("{{7*7}}", "49").replace("{{ 7 * 7 }}", "49")).encode()
            content_type = "text/plain"
        elif path == "/cmdi":
            value = params.get("ip", [""])[0]
            body = ("diagnostic-result:" + value).encode()
            content_type = "text/plain"
        elif path == "/ssrf":
            requested = params.get("url", [""])[0]
            if requested.startswith("file:///etc/passwd"):
                body = b"root:x:0:0:OPOSITE-SSRF-FIXTURE:/root:/bin/sh"
            else:
                body = b"blocked by the OPOSITE disposable SSRF fixture"
            content_type = "text/plain"
        elif path == "/joomla/":
            body = b'<html><head><meta name="generator" content="Joomla! 4.4.0"></head><body>Joomla disposable fixture</body></html>'
            content_type = "text/html"
        elif path == "/joomla/administrator/":
            body = b'<html><title>Joomla! Administration Login</title><form></form></html>'
            content_type = "text/html"
        elif path == "/joomla/language/en-GB/en-GB.xml":
            body = b'<metafile version="4.4.0" />'
            content_type = "application/xml"
        elif path == "/nosql":
            body = b'{"status":"fixture","items":[]}'
            content_type = "application/json"
        elif path == "/api/v1/users":
            body = b'{"users": []}'
            content_type = "application/json"
        elif path == "/openapi.json":
            body = b'{"openapi":"3.0.3","info":{"title":"OPOSITE disposable API","version":"1.0.0"},"servers":[{"url":"http://web-fixture.test"}],"paths":{"/api/v1/users":{"get":{"parameters":[{"name":"limit","in":"query","required":false,"schema":{"type":"integer","example":1}}],"responses":{"200":{"description":"Synthetic users","content":{"application/json":{"schema":{"type":"object","properties":{"users":{"type":"array","items":{"type":"object"}}}}}}}}}}}}'
            content_type = "application/json"
        elif path == "/wp/":
            body = b'<html><head><meta name="generator" content="WordPress 6.4.3"></head><body><a href="/wp/wp-login.php">Log in</a><a href="/wp/wp-json/">API</a></body></html>'
            content_type = "text/html"
        elif path == "/wp/wp-login.php":
            body = b'<html><title>WordPress Login</title><form><input name="log"><input name="pwd"></form></html>'
            content_type = "text/html"
        elif path == "/wp/wp-json/":
            body = b'{"name":"OPOSITE disposable WordPress fixture","url":"http://web-fixture.test/wp/","namespaces":["wp/v2"]}'
            content_type = "application/json"
        elif path == "/wp/readme.html":
            body = b"<html><body><h1>WordPress</h1><br />Version 6.4.3</body></html>"
            content_type = "text/html"
        elif path == "/wp/wp-content/":
            body = b"<html><body><a href='/wp/wp-content/plugins/'>plugins</a><a href='/wp/wp-content/themes/'>themes</a></body></html>"
            content_type = "text/html"
        elif path in {"/wp/wp-content/plugins/", "/wp/wp-content/themes/"}:
            body = b"<html><body>OPOSITE disposable WordPress fixture directory</body></html>"
            content_type = "text/html"
        elif path == "/wp/wp-includes/version.php":
            body = b"<?php $wp_version = '6.4.3'; ?>"
            content_type = "text/plain"
        elif path == "/drupal/":
            body = b'<html><head><meta name="Generator" content="Drupal 7"></head><body>Drupal disposable fixture</body></html>'
            content_type = "text/html"
        elif path == "/drupal/CHANGELOG.txt":
            body = b"Drupal 7.101, 2026-01-01\\n"
            content_type = "text/plain"
        elif path == "/drupal/sites/all/modules/views/README.txt":
            body = b"Views module disposable fixture\\n"
            content_type = "text/plain"
        elif path == "/search":
            value = params.get("q", [""])[0]
            body = ("search-result:" + value).encode() if value else b"no query supplied"
            content_type = "text/plain"
        elif path == "/reflect":
            value = params.get("q", [""])[0].encode()
            body = b"<html><body>Search result: " + value + b"</body></html>"
            content_type = "text/html"
        elif path == "/sqli":
            value = params.get("id", ["1"])[0]
            try:
                rows = database.execute(f"SELECT name FROM items WHERE id = {value}").fetchall()
                body = ("rows:" + ",".join(row[0] for row in rows)).encode()
            except sqlite3.Error:
                body = b"database error"
            content_type = "text/plain"
        elif path == "/":
            body = b'<html><head><script src="/assets/app.js"></script></head><body><a href="/admin">Admin</a></body></html>'
            content_type = "text/html"
        else:
            body = b"not found"
            content_type = "text/plain"
            status_code = 404
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        from urllib.parse import urlsplit
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        if path == "/graphql":
            body = b'{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","fields":[{"name":"users"}]}]}}}'
            self.send_response(200); self.send_header("Content-Type", "application/json")
        elif path == "/xml":
            body = b'<?xml version="1.0"?><response>OPOSITE XML fixture</response>'
            self.send_response(200); self.send_header("Content-Type", "application/xml")
        else:
            body = b"not found"; self.send_response(404)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *args): pass
class Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"ready"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
threading.Thread(target=lambda: http.server.ThreadingHTTPServer(("0.0.0.0", 8081), Health).serve_forever(), daemon=True).start()
http.server.ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
""",
        encoding="utf-8",
    )
    return temporary

def create_hydra_fixture() -> tempfile.TemporaryDirectory:
    """Create a disposable HTTP Basic Auth service with synthetic admin:admin credentials."""
    temporary = tempfile.TemporaryDirectory(prefix="oposite-hydra-fixture-")
    root = Path(temporary.name)
    root.chmod(0o755)
    (root / "server.py").write_text(
        "import base64, http.server, threading\n"
        "class Handler(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self):\n"
        "  expected = \"Basic \" + base64.b64encode(b'admin:admin').decode()\n"
        "  if self.headers.get('Authorization') == expected:\n"
        "   body=b'OPOSITE disposable authenticated fixture'; self.send_response(200)\n"
        "  else:\n"
        "   body=b'authentication required'; self.send_response(401); self.send_header('WWW-Authenticate','Basic realm=OPOSITE-LAB')\n"
        "  self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)\n"
        " def log_message(self,*args): pass\n"
        "class Health(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b'ready')\n"
        " def log_message(self,*args): pass\n"
        "threading.Thread(target=lambda:http.server.HTTPServer(('0.0.0.0',8081),Health).serve_forever(),daemon=True).start()\n"
        "http.server.HTTPServer(('0.0.0.0',80),Handler).serve_forever()\n",
        encoding="utf-8",
    )
    return temporary


def create_ssh_fixture() -> tempfile.TemporaryDirectory:
    """Create a disposable SSH protocol endpoint with a generated ephemeral host key."""
    temporary = tempfile.TemporaryDirectory(prefix="oposite-ssh-fixture-")
    root = Path(temporary.name)
    root.chmod(0o755)
    (root / "server.py").write_text(
        "import http.server, socket, threading, time\n"
        "import paramiko\n"
        "host_key=paramiko.RSAKey.generate(2048)\n"
        "class Health(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b'ready')\n"
        " def log_message(self,*args): pass\n"
        "class Server(paramiko.ServerInterface):\n"
        " def check_auth_none(self,username): return paramiko.AUTH_FAILED\n"
        " def get_allowed_auths(self,username): return 'password'\n"
        " def check_channel_request(self,kind,chanid): return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED\n"
        "def serve(conn):\n"
        " transport=paramiko.Transport(conn); transport.add_server_key(host_key)\n"
        " try: transport.start_server(server=Server()); time.sleep(3)\n"
        " except Exception: pass\n"
        " finally: transport.close(); conn.close()\n"
        "def loop():\n"
        " sock=socket.socket(); sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); sock.bind(('0.0.0.0',22)); sock.listen(20)\n"
        " while True:\n"
        "  conn,_=sock.accept(); threading.Thread(target=serve,args=(conn,),daemon=True).start()\n"
        "threading.Thread(target=lambda:http.server.HTTPServer(('0.0.0.0',8081),Health).serve_forever(),daemon=True).start()\n"
        "loop()\n",
        encoding="utf-8",
    )
    return temporary


def create_websocket_fixture() -> tempfile.TemporaryDirectory:
    """Create a local echo WebSocket endpoint and HTTP readiness service."""
    temporary = tempfile.TemporaryDirectory(prefix="oposite-websocket-fixture-")
    root = Path(temporary.name)
    root.chmod(0o755)
    (root / "server.py").write_text(
        "import asyncio, http.server, threading\n"
        "import websockets\n"
        "async def echo(ws):\n"
        " async for message in ws: await ws.send(message)\n"
        "async def serve_ws():\n"
        " async with websockets.serve(echo,'0.0.0.0',8765): await asyncio.Future()\n"
        "class Health(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b'ready')\n"
        " def log_message(self,*args): pass\n"
        "threading.Thread(target=lambda:http.server.HTTPServer(('0.0.0.0',8081),Health).serve_forever(),daemon=True).start()\n"
        "asyncio.run(serve_ws())\n",
        encoding="utf-8",
    )
    return temporary


def create_rdp_fixture() -> tempfile.TemporaryDirectory:
    """Create a minimal local RDP negotiation responder without an OS login surface."""
    temporary = tempfile.TemporaryDirectory(prefix="oposite-rdp-fixture-")
    root = Path(temporary.name)
    root.chmod(0o755)
    (root / "server.py").write_text(
        "import http.server, socket, threading\n"
        "response=bytes.fromhex('030000130ed000001234000200080003000000')\n"
        "def loop():\n"
        " sock=socket.socket(); sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); sock.bind(('0.0.0.0',3389)); sock.listen(10)\n"
        " while True:\n"
        "  conn,_=sock.accept()\n"
        "  try: conn.recv(4096); conn.sendall(response)\n"
        "  except OSError: pass\n"
        "  finally: conn.close()\n"
        "class Health(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b'ready')\n"
        " def log_message(self,*args): pass\n"
        "threading.Thread(target=lambda:http.server.HTTPServer(('0.0.0.0',8081),Health).serve_forever(),daemon=True).start()\n"
        "loop()\n",
        encoding="utf-8",
    )
    return temporary


def create_whois_fixture() -> tempfile.TemporaryDirectory:
    """Create a local WHOIS-like TCP service with synthetic registration data."""
    temporary = tempfile.TemporaryDirectory(prefix="oposite-whois-fixture-")
    root = Path(temporary.name)
    root.chmod(0o755)
    (root / "server.py").write_text(
        "import http.server, socketserver, threading\n"
        "class Health(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self):\n"
        "  self.send_response(200); self.end_headers(); self.wfile.write(b'ready')\n"
        " def log_message(self, *args): pass\n"
        "class Whois(socketserver.StreamRequestHandler):\n"
        " def handle(self):\n"
        "  self.rfile.readline()\n"
        "  self.wfile.write(b'Domain Name: EXAMPLE.TEST\\r\\nRegistrar: OPOSITE LAB REGISTRAR\\r\\nCreation Date: 2026-01-01\\r\\nName Server: NS1.EXAMPLE.TEST\\r\\n')\n"
        "class Server(socketserver.ThreadingTCPServer): allow_reuse_address = True\n"
        "threading.Thread(target=lambda: http.server.HTTPServer(('0.0.0.0',8081),Health).serve_forever(),daemon=True).start()\n"
        "Server(('0.0.0.0',4343),Whois).serve_forever()\n",
        encoding="utf-8",
    )
    return temporary

def create_smb_fixture() -> tempfile.TemporaryDirectory:
    """Create an anonymous, read-only Impacket SMB share and local health endpoint."""
    temporary = tempfile.TemporaryDirectory(prefix="oposite-smb-fixture-")
    root = Path(temporary.name)
    root.chmod(0o755)
    (root / "server.py").write_text(
        "import http.server, threading, time\n"
        "from impacket.smbserver import SimpleSMBServer\n"
        "class Health(http.server.BaseHTTPRequestHandler):\n"
        " def do_GET(self):\n"
        "  self.send_response(200); self.end_headers(); self.wfile.write(b'ready')\n"
        " def log_message(self, *args): pass\n"
        "threading.Thread(target=lambda: http.server.HTTPServer(('0.0.0.0',8081),Health).serve_forever(),daemon=True).start()\n"
        "server = SimpleSMBServer(listenAddress='0.0.0.0', listenPort=445)\n"
        "server.addShare('public', '/tmp', 'OPOSITE disposable test share', 'yes')\n"
        "server.setSMB2Support(True)\n"
        "server.start()\n"
        "while True: time.sleep(60)\n",
        encoding="utf-8",
    )
    return temporary


def target_is_ready(image: str, network: str, ready_url: str, alias: str) -> bool:
    resolved_url = ready_url.replace("{target_alias}", alias)
    probe = (
        "import ssl, time, urllib.request\n"
        f"url='{resolved_url}'\n"
        "context = ssl._create_unverified_context() if url.startswith('https://') else None\n"
        "last=None\n"
        "for _ in range(45):\n"
        "    try:\n"
        "        urllib.request.urlopen(url,context=context,timeout=2).read(1)\n"
        "        break\n"
        "    except Exception as exc:\n"
        "        last=exc\n"
        "        time.sleep(2)\n"
        "else:\n"
        "    raise SystemExit(str(last))\n"
    )
    return docker(["run", "--rm", "--network", network, image, "python3", "-c", probe], 100).returncode == 0


def check_target_readiness(
    image: str,
    network: str,
    checks: list[tuple[str, str, str, str]],
    max_workers: int = TARGET_READY_WORKERS,
) -> list[str]:
    """Probe every started disposable target concurrently with a bounded helper pool."""
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or not 1 <= max_workers <= MAX_WORKERS:
        raise ValueError(f"max_workers must be between 1 and {MAX_WORKERS}")
    if not checks:
        return []

    failures: list[str] = []
    with ThreadPoolExecutor(
        max_workers=min(max_workers, len(checks)), thread_name_prefix="oposite-ready"
    ) as executor:
        future_checks = {
            executor.submit(target_is_ready, image, network, ready_url, alias): (profile_id, target)
            for profile_id, target, ready_url, alias in checks
        }
        for future in as_completed(future_checks):
            profile_id, target = future_checks[future]
            try:
                ready = future.result()
                failure_reason = "readiness URL did not respond"
            except Exception as exc:
                ready = False
                failure_reason = f"readiness probe error: {type(exc).__name__}: {exc}"
            if ready:
                continue
            target_logs = docker(["logs", target], 30)
            log_excerpt = ((target_logs.stdout or "") + (target_logs.stderr or ""))[-2000:]
            failures.append(
                f"Target profile {profile_id} failed readiness ({failure_reason}); "
                f"container logs: {log_excerpt or '[no container logs]'}"
            )
    return failures


def iter_case_batches(cases: list[dict[str, Any]], batch_size: int = DEFAULT_BATCH_SIZE):
    """Yield ordered batches of distinct tools, keeping every tool's cases together."""
    if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= MAX_BATCH_SIZE:
        raise ValueError(f"batch_size must be between 1 and {MAX_BATCH_SIZE}")
    grouped: dict[str, list[dict[str, Any]]] = {}
    for case in cases:
        tool = case.get("tool") or case.get("id")
        if not isinstance(tool, str) or not tool:
            raise ValueError("Every runtime case must declare a tool or id")
        grouped.setdefault(tool, []).append(case)
    tools = list(grouped)
    for start in range(0, len(tools), batch_size):
        batch_tools = tools[start:start + batch_size]
        yield [case for tool in batch_tools for case in grouped[tool]]


def execute_case_queue(
    cases: list[dict[str, Any]], profiles: dict[str, Any], image: str,
    network: str, workers_limit: int = DEFAULT_WORKERS,
    tool_images: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Run every case through one bounded worker pool; failures never stop queued cases."""
    if isinstance(workers_limit, bool) or not isinstance(workers_limit, int) or not 1 <= workers_limit <= MAX_WORKERS:
        raise ValueError(f"workers_limit must be between 1 and {MAX_WORKERS}")
    if not cases:
        return []
    tool_images = tool_images or {}
    image_gates = {
        image_id: Semaphore(min(workers_limit, config.get("max_concurrent", workers_limit)))
        for image_id, config in tool_images.items()
    }

    def run_case(case: dict[str, Any]) -> dict[str, Any]:
        profile = profiles[case["profile"]]
        image_id = profile.get("tool_image", "default")
        if image_id == "default":
            return execute_case(case, profile, image, network)
        image_config = tool_images.get(image_id)
        if not image_config:
            raise ValueError(f"Unknown tool image selected by profile: {image_id}")
        with image_gates[image_id]:
            return execute_case(case, profile, image_config["image"], network)

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(workers_limit, len(cases)), thread_name_prefix="oposite-lab") as executor:
        future_cases = {
            executor.submit(run_case, case): case
            for case in cases
        }
        for future in as_completed(future_cases):
            case = future_cases[future]
            try:
                result = future.result()
            except Exception as exc:
                result = {
                    "id": case["id"], "tool": case["tool"], "binary": case["binary"],
                    "status": "failed", "expected_output_matched": False,
                    "duration_seconds": 0.0, "output_excerpt": safe_output_excerpt(case, ""),
                    "reason": f"Unexpected test worker error: {type(exc).__name__}: {exc}",
                }
            results.append(result)
            print(
                f"{result['status'].upper()} {case['id']}: "
                f"{result['reason'] or 'expected result found'}",
                flush=True,
            )
            if result["status"] == "failed" and result.get("output_excerpt"):
                print(f"DIAGNOSTIC {case['id']}:\\n{result['output_excerpt']}", flush=True)
    return results

def run_lab(
    data: dict[str, Any], coverage: dict[str, Any], build: bool,
    batch_size: int = DEFAULT_BATCH_SIZE, workers_limit: int = DEFAULT_WORKERS,
) -> dict[str, Any]:
    if isinstance(workers_limit, bool) or not isinstance(workers_limit, int) or not 1 <= workers_limit <= MAX_WORKERS:
        raise ValueError(f"workers_limit must be between 1 and {MAX_WORKERS}")
    batches = list(iter_case_batches(data["cases"], batch_size))
    image, default_target_image = data["tool_image"], data["target_image"]
    tool_images = data.get("tool_images", {})
    suffix = uuid.uuid4().hex[:10]
    network = f"oposite-lab-{suffix}"
    target_names: list[str] = []
    target_fixture_dirs: list[tempfile.TemporaryDirectory] = []
    results: list[dict[str, Any]] = []
    error, cleanup_errors = "", []
    started = datetime.now(timezone.utc).isoformat()
    try:
        if build:
            print(f"BUILD {image}", flush=True)
            built = docker(["build", "-f", "tools_service/Dockerfile", "-t", image, "."], 3600)
            if built.returncode:
                raise LabError((built.stderr or built.stdout)[-4000:])
            for image_id, image_config in tool_images.items():
                print(f"BUILD {image_config['image']} ({image_id})", flush=True)
                built = docker(["build", "-f", image_config["dockerfile"], "-t", image_config["image"], "."], 3600)
                if built.returncode:
                    raise LabError((built.stderr or built.stdout)[-4000:])
        else:
            required_images = [("default", image)] + [
                (image_id, image_config["image"])
                for image_id, image_config in tool_images.items()
            ]
            for image_id, image_name in required_images:
                if docker(["image", "inspect", image_name]).returncode:
                    raise LabError(
                        f"Tools image {image_name!r} ({image_id}) is missing; build it or omit --skip-build"
                    )

        pulled_images: set[str] = set()
        for profile_id, profile in data["profiles"].items():
            target_image = profile.get("image", default_target_image)
            if target_image == "tools_image":
                continue
            if target_image not in pulled_images:
                pulled = docker(["pull", target_image], 600)
                if pulled.returncode:
                    raise LabError(pulled.stderr.strip() or f"Could not pull target image for {profile_id}")
                pulled_images.add(target_image)

        net = docker(["network", "create", "--driver", "bridge", "--internal", network])
        if net.returncode:
            raise LabError(net.stderr.strip() or "Could not create isolated internal Docker network")

        readiness_checks: list[tuple[str, str, str, str]] = []
        target_preparation_started = time.monotonic()
        for profile_id, profile in data["profiles"].items():
            target = f"oposite-lab-{profile_id}-{suffix}"
            target_names.append(target)
            target_image = profile.get("image", default_target_image)
            alias = profile["target_alias"]
            print(f"START TARGET {profile_id}: {target_image}", flush=True)
            target_args = [
                "run", "-d", "--name", target, "--network", network,
                "--network-alias", alias,
            ]
            fixture_type = profile.get("fixture_type")
            if fixture_type in {"smb", "web", "hydra", "ssh", "rdp"}:
                # SMB (445) and HTTP (80) fixtures bind privileged ports.
                # Give these disposable targets only NET_BIND_SERVICE.
                target_args.extend([
                    "--user", "0", "--cap-drop=ALL", "--cap-add=NET_BIND_SERVICE",
                    "--security-opt=no-new-privileges",
                ])
            if fixture_type in {"tls", "smtp", "ftp", "smb", "whois", "web", "hydra", "ssh", "websocket", "rdp"}:
                fixture_dir = {
                    "tls": create_tls_fixture, "smtp": create_smtp_fixture, "ftp": create_ftp_fixture,
                    "smb": create_smb_fixture, "whois": create_whois_fixture, "web": create_web_fixture,
                    "hydra": create_hydra_fixture, "ssh": create_ssh_fixture,
                    "websocket": create_websocket_fixture, "rdp": create_rdp_fixture,
                }[fixture_type]()
                target_fixture_dirs.append(fixture_dir)
                fixture_python = (
                    "/opt/toolsenv/bin/python" if fixture_type in {"smb", "websocket"}
                    else "/opt/netexec-venv/bin/python" if fixture_type == "ssh"
                    else "python3"
                )
                target_args.extend([
                    "--mount", f"type=bind,src={Path(fixture_dir.name).resolve()},dst=/tls,readonly",
                    image, fixture_python, "/tls/server.py",
                ])
            else:
                target_args.append(target_image)
            target_run = docker(target_args, 120)
            if target_run.returncode:
                raise LabError(target_run.stderr.strip() or f"Could not start target profile {profile_id}")
            ready_url = profile.get("ready_url", "http://{target_alias}:3000/")
            readiness_checks.append((profile_id, target, ready_url, alias))

        readiness_failures = check_target_readiness(image, network, readiness_checks)
        if readiness_failures:
            raise LabError("; ".join(readiness_failures))
        print(
            f"TARGET PREPARATION COMPLETE: {len(readiness_checks)} targets in "
            f"{time.monotonic() - target_preparation_started:.2f}s; "
            f"up to {min(TARGET_READY_WORKERS, len(readiness_checks))} concurrent readiness probes",
            flush=True,
        )

        print(
            f"QUEUED {len(data['cases'])} isolated lab cases in {len(batches)} batches "
            f"(up to {batch_size} distinct tools per batch; max {workers_limit} concurrent workers)",
            flush=True,
        )
        for batch_number, batch in enumerate(batches, start=1):
            print(
                f"QUEUED GROUP {batch_number}/{len(batches)}: "
                f"{len({case.get('tool') or case.get('id') for case in batch})} tools / {len(batch)} cases",
                flush=True,
            )
        print(
            f"START CONTINUOUS QUEUE: {len(data['cases'])} cases, "
            f"{min(workers_limit, len(data['cases']))} workers; no batch barriers",
            flush=True,
        )
        results.extend(execute_case_queue(
            data["cases"], data["profiles"], image, network, workers_limit, tool_images
        ))
        print(f"FINISHED CONTINUOUS QUEUE: {len(results)}/{len(data['cases'])} cases accounted for", flush=True)
    except LabError as exc:
        error = str(exc)
    finally:
        for item in results:
            if item.get("cleanup_error"):
                cleanup_errors.append(f"Case {item['id']} container cleanup: {item['cleanup_error']}")
        # Names are unique to this run; always attempt removal even after partial startup.
        for target in target_names:
            try:
                docker(["rm", "-f", target], 60)
            except LabError as exc:
                cleanup_errors.append(f"Could not remove target {target}: {exc}")
        try:
            docker(["network", "rm", network], 60)
        except LabError as exc:
            cleanup_errors.append(f"Could not remove network: {exc}")
        for target in target_names:
            try:
                if docker(["container", "inspect", target], 30).returncode == 0:
                    cleanup_errors.append(f"Disposable target remains after cleanup: {target}")
            except LabError as exc:
                cleanup_errors.append(f"Could not verify target cleanup for {target}: {exc}")
        for fixture_dir in target_fixture_dirs:
            try:
                fixture_dir.cleanup()
            except OSError as exc:
                cleanup_errors.append(f"Could not remove TLS fixture files: {exc}")
        try:
            if docker(["network", "inspect", network], 30).returncode == 0:
                cleanup_errors.append(f"Disposable network remains after cleanup: {network}")
        except LabError as exc:
            cleanup_errors.append(f"Could not verify network cleanup: {exc}")

    passed = sum(item["status"] == "passed" for item in results)
    failed = sum(item["status"] == "failed" for item in results)
    execution_failed = bool(error or cleanup_errors or failed or len(results) != len(data["cases"]))
    coverage_status = "complete" if not coverage["pending_tools"] else "partial"
    lab_status = "failed" if execution_failed else ("passed" if coverage_status == "complete" else "partial")
    return {
        "started_at": started, "finished_at": datetime.now(timezone.utc).isoformat(),
        "lab_status": lab_status, "catalogue_coverage_status": coverage_status,
        "tool_image": image,
        "tool_images": {image_id: config["image"] for image_id, config in tool_images.items()},
        "target_profiles": list(data["profiles"]),
        "target_network_is_internal": True, "target_published_to_host": False, "results": results,
        "summary": {
            "cases_total": len(data["cases"]), "cases_passed": passed, "cases_failed": failed,
            "catalogue_tools_total": len(coverage["registered_tools"]),
            "catalogue_tools_with_real_lab_case": len(coverage["catalogue_verified_tools"]),
            "catalogue_tools_with_partial_lab_case": len(coverage["partial_tools"]),
            "partial_tools": sorted(coverage["partial_tools"]),
            "catalogue_tools_not_yet_lab_tested": len(catalogue_unverified_tools(coverage)),
            "pending_tools": sorted(coverage["pending_tools"]),
            "paused_tools": sorted(coverage["paused_tools"]),
        },
        "error": error, "cleanup_errors": cleanup_errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--validate-only", action="store_true", help="Check manifest/registry without Docker")
    parser.add_argument("--skip-build", action="store_true", help="Use an already-built tools image")
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE, help="Distinct tools per sequential batch (1-20)")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="Concurrent tool cases per batch (1-10)")
    args = parser.parse_args(argv)
    if not 1 <= args.batch_size <= MAX_BATCH_SIZE:
        parser.error(f"--batch-size must be between 1 and {MAX_BATCH_SIZE}")
    if not 1 <= args.workers <= MAX_WORKERS:
        parser.error(f"--workers must be between 1 and {MAX_WORKERS}")
    try:
        data = load_manifest()
        coverage = validate_manifest(data)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"TOOL LAB CONFIGURATION ERROR: {exc}", file=sys.stderr)
        return 2
    print(
        f"CATALOGUE COVERAGE: {len(coverage['catalogue_verified_tools'])}/{len(coverage['registered_tools'])} active tools have real lab cases; "
        f"{len(coverage['partial_tools'])} have partial-only checks; "
        f"{len(coverage['pending_tools'])} remain explicitly unverified.",
        flush=True,
    )
    if args.validate_only:
        print("Manifest validation passed. No tool execution was performed.")
        return 0
    report = run_lab(data, coverage, build=not args.skip_build, batch_size=args.batch_size, workers_limit=args.workers)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"REPORT: {args.report}", flush=True)
    print(
        f"RESULT: {report['summary']['cases_passed']} passed, {report['summary']['cases_failed']} failed; "
        f"{report['summary']['catalogue_tools_not_yet_lab_tested']} tools remain unverified.",
        flush=True,
    )
    print(f"LAB STATUS: {report['lab_status']} (catalogue coverage: {report['catalogue_coverage_status']})", flush=True)
    if report["catalogue_coverage_status"] != "complete":
        print(
            f"::warning::Only {report['summary']['catalogue_tools_with_real_lab_case']}/"
            f"{report['summary']['catalogue_tools_total']} registered tools have real lab cases. "
            "Unverified tools are not being reported as passed.",
            flush=True,
        )
    if report["error"]:
        print(f"LAB ERROR: {report['error']}", file=sys.stderr)
    for item in report["cleanup_errors"]:
        print(f"CLEANUP ERROR: {item}", file=sys.stderr)
    return 0 if report["lab_status"] in {"passed", "partial"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
