"""Audit that every binary-backed registered tool exists in the cloud worker image.

The intentionally deferred tools are listed explicitly. Any other missing
executable fails CI instead of silently shipping a tool that cannot run.
"""
from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

INTENTIONALLY_DEFERRED = {
    "zap-baseline.py": "Runs in the dedicated Java/ZAP worker built from tools_service/Dockerfile.zap.",
    "zap-full-scan.py": "Runs in the dedicated Java/ZAP worker built from tools_service/Dockerfile.zap.",
    "changeme": "Legacy default-credential scanner remains deferred pending a maintained, isolated runtime review.",
    "metagoofil": "The legacy implementation is Python 2-only; its Python 3 fork was archived in November 2026 after its search dependency stopped working.",
    "ppmap": "Requires Chromium and a dedicated browser-enabled worker; it is not bundled in the lean tools image.",
}


def local_only_binaries() -> set[str]:
    base_path = Path(__file__).resolve().parents[1] / "engine" / "adapters" / "base.py"
    tree = ast.parse(base_path.read_text(encoding="utf-8"), filename=str(base_path))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "LOCAL_ONLY_BINARIES"
            for target in node.targets
        ):
            value = node.value
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "frozenset":
                return set(ast.literal_eval(value.args[0]))
    raise RuntimeError("LOCAL_ONLY_BINARIES was not found in engine/adapters/base.py")


def classify_inventory(expected: dict[str, str], inventory: dict) -> dict:
    local_only = local_only_binaries()
    dedicated_binaries = {"zap-baseline.py", "zap-full-scan.py"}
    paused_binaries = {"changeme"}
    deferred_binaries = {"metagoofil", "ppmap"}
    special_binaries = dedicated_binaries | paused_binaries | deferred_binaries
    available = inventory.get("available", {})
    missing = inventory.get("missing", [])

    hosted_tools = {
        tool: binary for tool, binary in expected.items()
        if binary not in local_only and binary not in special_binaries
    }
    hosted_available = {
        tool: available[tool] for tool in hosted_tools if tool in available
    }
    local_only_tools = [
        {"tool": tool, "binary": binary, "installed": tool in available}
        for tool, binary in expected.items()
        if binary in local_only and binary not in special_binaries
    ]
    dedicated_worker_tools = [
        {"tool": tool, "binary": binary, "installed": tool in available}
        for tool, binary in expected.items()
        if binary in dedicated_binaries
    ]
    paused_tools = [
        {"tool": tool, "binary": binary, "installed": tool in available}
        for tool, binary in expected.items()
        if binary in paused_binaries
    ]
    deferred_tools = [
        {"tool": tool, "binary": binary, "reason": INTENTIONALLY_DEFERRED[binary]}
        for tool, binary in expected.items()
        if binary in deferred_binaries
    ]
    unexpected = [
        item for item in missing
        if item["binary"] not in local_only and item["binary"] not in special_binaries
    ]
    return {
        "hosted_expected": hosted_tools,
        "hosted_available": hosted_available,
        "local_only": local_only_tools,
        "dedicated_worker": dedicated_worker_tools,
        "paused": paused_tools,
        "deferred": deferred_tools,
        "unexpected": unexpected,
    }


def registered_binaries() -> dict[str, str]:
    registry_path = Path(__file__).resolve().parents[1] / "engine" / "registry.py"
    tree = ast.parse(registry_path.read_text(encoding="utf-8"), filename=str(registry_path))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "_BINARY_NAMES"
            for target in node.targets
        ):
            mapping = ast.literal_eval(node.value)
            return {
                tool: binary
                for tool, binary in mapping.items()
                if isinstance(binary, str) and binary.strip()
            }
    raise RuntimeError("_BINARY_NAMES mapping was not found in engine/registry.py")


# Help/version-only probes. Every argument here is non-scanning: the
# command must print its own usage or version and exit without a target.
# Keep this list explicit so an unfamiliar CLI is never guessed into an
# active invocation by the CI audit.
RUNTIME_HELP_PROBES = {
    "nmap": ["--help"],
    "sqlmap": ["--version"],
    "testssl.sh": ["--help"],
    "nikto": ["-Help"],
    "whatweb": ["--help"],
    "wpscan": ["--version"],
    "wafw00f": ["--help"],
    "dnsrecon": ["-h"],
    "arjun": ["--help"],
    "commix": ["--help"],
    "sslscan": ["--help"],
    "git-dumper": ["--help"],
    "oralyzer": ["--help"],
    "shcheck": ["--help"],
    "droopescan": ["--help"],
    "parsero": ["--help"],
    "graphql-cop": ["--help"],
    "kube-hunter": ["--help"],
    "schemathesis": ["--help"],
    "bandit": ["--help"],
    "brakeman": ["--help"],
    "hydra": ["-h"],
    "ssh-audit": ["--help"],
    "altdns": ["--help"],
    "trufflehog": ["--version"],
    "observatory": ["--help"],
    "rustscan": ["--version"],
    "trivy": ["--version"],
    "wshawk": ["--help"],
    "xxexploiter": ["--help"],
    "semgrep": ["--version"],
    "njsscan": ["--help"],
    "mobsfscan": ["--help"],
    "checkov": ["--version"],
    "dirhunt": ["--help"],
    "dalfox": ["--help"],
    "ssllabs-scan": ["-h"],
    "amass": ["-h"],
    "cloudbrute": ["-h"],
    "dnsx": ["-h"],
    "ffuf": ["-h"],
    "gau": ["-h"],
    "gitleaks": ["-h"],
    "gobuster": ["-h"],
    "gosec": ["-h"],
    "gospider": ["-h"],
    "gowitness": ["-h"],
    "httpx": ["-h"],
    "interactsh-client": ["-h"],
    "katana": ["-h"],
    "kr": ["-h"],
    "kube-bench": ["-h"],
    "naabu": ["-h"],
    "nuclei": ["-h"],
    "osv-scanner": ["-h"],
    "s3scanner": ["-h"],
    "subfinder": ["-h"],
    "theHarvester": ["-h"],
    "enum4linux-ng": ["--help"],
}


# Some native tools deliberately return a non-zero usage code for a help-only
# invocation. Accept only the specific documented behavior observed for Hydra.
RUNTIME_ALLOWED_HELP_EXIT_CODES = {"hydra": {255}}


def smoke_test_hosted_runtimes(image: str, expected: dict[str, str], available: dict) -> int:
    """Run explicit help/version probes for selected final-image executables."""
    available_binaries = {
        binary: available[tool]
        for tool, binary in expected.items()
        if tool in available
    }
    probes = {
        binary: args
        for binary, args in RUNTIME_HELP_PROBES.items()
        if binary in available_binaries
    }
    missing_probe_targets = sorted(set(RUNTIME_HELP_PROBES) - set(available_binaries))
    if missing_probe_targets:
        print(
            "FAIL: expected runtime-probe binaries are missing from the hosted image: "
            + ", ".join(missing_probe_targets),
            file=sys.stderr,
        )
        return 1

    payload = {
        binary: {
            "path": available_binaries[binary],
            "args": args,
            "allowed_exit_codes": sorted(RUNTIME_ALLOWED_HELP_EXIT_CODES.get(binary, set())),
        }
        for binary, args in probes.items()
    }
    runner = r"""
import json, subprocess, sys
probes = json.load(sys.stdin)
failures = []
for binary, item in probes.items():
    command = [item["path"], *item["args"]]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=20, check=False
        )
    except Exception as exc:
        failures.append((binary, f"could not start: {exc}"))
        continue
    output = (result.stdout + "\n" + result.stderr).strip()
    allowed_nonzero = set(item.get("allowed_exit_codes", []))
    expected_hydra_usage = (
        binary == "hydra"
        and result.returncode == 255
        and "Hydra" in output
        and "Hydra is a tool" in output
        and "Examples:" in output
    )
    if result.returncode != 0 and not (
        result.returncode in allowed_nonzero and expected_hydra_usage
    ):
        failures.append((binary, f"exit {result.returncode}: {output[-1200:]}"))
    elif not output:
        failures.append((binary, "help/version probe returned no output"))
    else:
        first_line = next((line.strip() for line in output.splitlines() if line.strip()), "")
        print(f"RUNTIME OK {binary}: {first_line[:180]}")
for binary, reason in failures:
    print(f"RUNTIME FAIL {binary}: {reason}", file=sys.stderr)
print(f"Final-image runtime probes: {len(probes) - len(failures)}/{len(probes)} passed.")
raise SystemExit(1 if failures else 0)
"""
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--entrypoint", "python3", image, "-c", runner],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    if result.returncode:
        print(result.stderr or "Final-image runtime probes failed.", file=sys.stderr)
        return result.returncode
    return 0


def main() -> int:
    image = sys.argv[1] if len(sys.argv) > 1 else "oposite-tools-service:ci"
    expected = registered_binaries()
    probe = r"""
import json, shutil, sys
expected = json.load(sys.stdin)
available, missing = {}, []
for tool, binary in expected.items():
    path = shutil.which(binary)
    if path:
        available[tool] = path
    else:
        missing.append({"tool": tool, "binary": binary})
print(json.dumps({"available": available, "missing": missing}, sort_keys=True))
"""
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--entrypoint", "python3", image, "-c", probe],
        input=json.dumps(expected),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    if result.returncode:
        print(result.stderr or result.stdout, file=sys.stderr)
        return result.returncode

    inventory = json.loads(result.stdout.strip().splitlines()[-1])
    classified = classify_inventory(expected, inventory)
    hosted_expected = classified["hosted_expected"]
    hosted_available = classified["hosted_available"]
    local_only = classified["local_only"]
    dedicated_worker = classified["dedicated_worker"]
    paused = classified["paused"]
    unexpected = classified["unexpected"]

    print(
        f"Hosted worker inventory: {len(hosted_available)}/{len(hosted_expected)} "
        f"cloud-routable binary-backed tools available."
    )
    print(f"Local-only (never routed to hosted workers): {len(local_only)}")
    for item in local_only:
        state = "binary present but blocked" if item["installed"] else "not installed; local execution only"
        print(f"LOCAL ONLY {item['tool']}: {item['binary']} - {state}")
    print(f"Dedicated Java/ZAP worker: {len(dedicated_worker)}")
    for item in dedicated_worker:
        reason = INTENTIONALLY_DEFERRED[item["binary"]]
        print(f"DEDICATED {item['tool']}: {item['binary']} - {reason}")
    print(f"Paused: {len(paused)}")
    for item in paused:
        reason = INTENTIONALLY_DEFERRED[item["binary"]]
        print(f"PAUSED {item['tool']}: {item['binary']} - {reason}")
    print(f"Deferred pending dedicated runtime: {len(classified['deferred'])}")
    for item in classified["deferred"]:
        print(f"DEFERRED {item['tool']}: {item['binary']} - {item['reason']}")
    for item in unexpected:
        print(f"MISSING {item['tool']}: {item['binary']}")

    if unexpected:
        print(
            f"FAIL: {len(unexpected)} hosted tools are missing from the worker image.",
            file=sys.stderr,
        )
        return 1

    if smoke_test_hosted_runtimes(image, expected, inventory.get("available", {})):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
