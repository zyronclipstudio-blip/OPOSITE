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
    "docker-bench-security.sh": "Local-only: requires the user's own Docker daemon/socket and is never mounted into Railway.",
    "prowler": "Local-only: requires each user's own cloud-provider credentials; shared cloud execution is not supported.",
    "scout": "Local-only: requires each user's own cloud-provider credentials; shared cloud execution is not supported.",
    "phoneinfoga": "Disabled until number-specific ownership/consent controls exist.",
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
    missing = inventory["missing"]
    deferred = [item for item in missing if item["binary"] in INTENTIONALLY_DEFERRED]
    unexpected = [item for item in missing if item["binary"] not in INTENTIONALLY_DEFERRED]

    print(
        f"Cloud worker inventory: {len(inventory['available'])}/{len(expected)} "
        f"binary-backed tools available."
    )
    print(f"Intentionally deferred: {len(deferred)}")
    for item in deferred:
        print(f"DEFERRED {item['tool']}: {item['binary']} - {INTENTIONALLY_DEFERRED[item['binary']]}")
    for item in unexpected:
        print(f"MISSING {item['tool']}: {item['binary']}")

    if unexpected:
        print(
            f"FAIL: {len(unexpected)} registered tools are missing from the worker image.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
