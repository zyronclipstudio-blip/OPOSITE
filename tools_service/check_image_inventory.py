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

MAX_IMAGE_SIZE_BYTES = 4_000_000_000  # Railway image limit: 4 GB (decimal bytes).\n\n\nINTENTIONALLY_DEFERRED = {
    "zap-baseline.py": "Requires Java and a dedicated memory budget; move to a separate worker.",
    "changeme": "Legacy default-credential scanner with an outdated dependency stack; needs an isolated runtime and explicit authorization controls.",
    "docker-bench-security.sh": "Requires host Docker daemon/socket access, which the Railway worker intentionally does not receive.",
    "prowler": "Large cloud-audit dependency tree; move to a dedicated worker.",
    "scout": "Large cloud-audit dependency tree; move to a dedicated worker.",
    "arachni": "Legacy Ruby scanner; requires a maintained replacement or isolated legacy runtime.",
    "phoneinfoga": "Phone-number OSINT remains disabled until number-specific consent and privacy safeguards exist.",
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



def image_size_bytes(image: str) -> int:
    """Return the local Docker image size in bytes."""
    result = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Size}}", image],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Docker could not inspect the built image.")
    try:
        return int(result.stdout.strip())
    except ValueError as exc:
        raise RuntimeError(f"Docker returned an invalid image size: {result.stdout!r}") from exc


def main() -> int:
    image = sys.argv[1] if len(sys.argv) > 1 else "oposite-tools-service:ci"
    try:
        size_bytes = image_size_bytes(image)
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        print(f"FAIL: could not verify Docker image size: {exc}", file=sys.stderr)
        return 1

    size_gb = size_bytes / 1_000_000_000
    print(f"Cloud worker image size: {size_gb:.2f} GB (limit 4.00 GB).")
    if size_bytes > MAX_IMAGE_SIZE_BYTES:
        print("FAIL: cloud worker image exceeds Railway's 4 GB image limit.", file=sys.stderr)
        return 1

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
