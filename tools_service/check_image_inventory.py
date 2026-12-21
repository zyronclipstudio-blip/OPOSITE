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
    special_binaries = dedicated_binaries | paused_binaries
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
    for item in unexpected:
        print(f"MISSING {item['tool']}: {item['binary']}")

    if unexpected:
        print(
            f"FAIL: {len(unexpected)} hosted tools are missing from the worker image.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
