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
    "metagoofil": "Paused until its archived Google-search backend is replaced with a reliable search provider.",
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
    # Pause by registry tool name as well as executable name: a stray or
    # transitive executable must never reactivate a deferred hosted scanner.
    paused_tool_names = {"default_creds_scan", "metadata_scan"}
    paused_binaries = {"changeme", "metagoofil"}
    special_binaries = dedicated_binaries | paused_binaries
    available = inventory.get("available", {})
    missing = inventory.get("missing", [])

    hosted_tools = {
        tool: binary for tool, binary in expected.items()
        if tool not in paused_tool_names and binary not in local_only and binary not in special_binaries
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
        if tool in paused_tool_names or binary in paused_binaries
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
        "unexpected": unexpected,
    }


def registered_tool_count() -> int:
    registry_path = Path(__file__).resolve().parents[1] / "engine" / "registry.py"
    tree = ast.parse(registry_path.read_text(encoding="utf-8"), filename=str(registry_path))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "_REGISTRY"
            for target in node.targets
        ):
            if isinstance(node.value, ast.Dict):
                return len(node.value.keys)
            raise RuntimeError("_REGISTRY is not a dictionary literal")
    raise RuntimeError("_REGISTRY mapping was not found in engine/registry.py")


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

    print(f"Registered OPOSITE tools: {registered_tool_count()}")
    print(
        f"Hosted worker inventory: {len(hosted_available)}/{len(hosted_expected)} "
        f"cloud-routable binary-backed tools available."
    )
    print(f"Local-only (never routed to hosted workers): {len(local_only)}")
    exposed_local_only = [item for item in local_only if item["installed"]]
    if exposed_local_only:
        for item in exposed_local_only:
            print(f"FAIL: local-only executable is present in cloud image: {item['tool']} ({item['binary']})")
        return 1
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
    for item in unexpected:
        print(f"MISSING {item['tool']}: {item['binary']}")

    if unexpected:
        print(
            f"FAIL: {len(unexpected)} hosted tools are missing from the worker image.",
            file=sys.stderr,
        )
        return 1

    # Launch every cloud-routable scanner's help command inside a networkless
    # container. This checks imports/runtime startup without sending scans to
    # external systems or touching customer targets.
    smoke_probe = r"""
import concurrent.futures, json, subprocess, sys
expected = json.load(sys.stdin)
def smoke(item):
    tool, binary = item
    # holehe treats unknown arguments as an email address and immediately
    # contacts external services. Import the installed package instead so
    # this networkless audit never sends a lookup for a fake address.
    if tool == "email_scan" and binary == "holehe":
        result = subprocess.run(
            ["/opt/toolsenv/bin/python3", "-c", "import holehe"],
            capture_output=True, text=True, errors="replace", timeout=12, check=False,
        )
        output = (result.stdout + "\\n" + result.stderr).strip()
        return {"tool": tool, "binary": binary, "ok": result.returncode == 0,
                "mode": "package-import", "detail": output[-1800:]}
    failures = []
    for flag in ("--help", "-h"):
        try:
            result = subprocess.run(
                [binary, flag], capture_output=True, text=True, errors="replace",
                timeout=12, check=False,
            )
        except subprocess.TimeoutExpired:
            failures.append(f"{flag}: timed out")
            continue
        except OSError as exc:
            failures.append(f"{flag}: {exc}")
            continue
        output = (result.stdout + "\\n" + result.stderr).strip()
        lowered = output.lower()
        help_text = any(token in lowered for token in (
            "usage:", "usage ", "options:", "available commands", "commands:",
            "show this help", "display help",
        ))
        if output and (result.returncode == 0 or help_text):
            return {"tool": tool, "binary": binary, "ok": True, "flag": flag}
        failures.append(f"{flag}: exit={result.returncode}, output={output[-1800:]!r}")
    return {"tool": tool, "binary": binary, "ok": False, "detail": "; ".join(failures)[-3000:]}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    results = list(pool.map(smoke, expected.items()))
print(json.dumps(results, sort_keys=True))
"""
    smoke = subprocess.run(
        [
            "docker", "run", "--rm", "-i", "--network", "none",
            "--entrypoint", "python3", image, "-c", smoke_probe,
        ],
        input=json.dumps(hosted_expected),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if smoke.returncode:
        print(smoke.stderr or smoke.stdout, file=sys.stderr)
        return smoke.returncode
    smoke_results = json.loads(smoke.stdout.strip().splitlines()[-1])
    passed = [item for item in smoke_results if item["ok"]]
    failed = [item for item in smoke_results if not item["ok"]]
    print(f"Hosted CLI startup smoke tests: {len(passed)}/{len(smoke_results)} passed.")
    for item in failed:
        print(f"CLI SMOKE FAILED {item['tool']} ({item['binary']}): {item['detail']}")
    if failed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
