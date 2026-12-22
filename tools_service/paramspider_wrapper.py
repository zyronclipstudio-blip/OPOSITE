#!/usr/bin/env python3
"""Run ParamSpider in a private temporary working directory."""

import argparse
import glob
import json
import os
import re
import subprocess
import tempfile
from urllib.parse import urlsplit


def normalize_domain(value: str) -> str:
    candidate = value.strip()
    if "://" in candidate:
        candidate = urlsplit(candidate).hostname or ""
    candidate = candidate.lower().rstrip(".")
    if not candidate or len(candidate) > 253 or not re.fullmatch(r"[a-z0-9.-]+", candidate):
        raise ValueError("Provide a valid domain name.")
    if candidate.startswith(".") or candidate.endswith(".") or ".." in candidate:
        raise ValueError("Provide a valid domain name.")
    return candidate


def main() -> int:
    parser = argparse.ArgumentParser(description="Isolated ParamSpider runner")
    parser.add_argument("-d", "--domain", required=True)
    args = parser.parse_args()

    try:
        domain = normalize_domain(args.domain)
    except ValueError as exc:
        print(json.dumps({"returncode": 2, "stdout": "", "stderr": str(exc), "findings": [], "timed_out": False}))
        return 2

    with tempfile.TemporaryDirectory(prefix="oposite-paramspider-") as workdir:
        try:
            proc = subprocess.run(
                ["paramspider", "-d", domain],
                cwd=workdir,
                capture_output=True,
                text=True,
                timeout=50,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            print(json.dumps({"returncode": 124, "stdout": stdout, "stderr": stderr, "findings": [], "timed_out": True}))
            return 124
        except Exception as exc:
            print(json.dumps({"returncode": 127, "stdout": "", "stderr": str(exc), "findings": [], "timed_out": False}))
            return 127

        result_files = sorted(glob.glob(os.path.join(workdir, "results", f"{domain}*.txt")))
        findings = []
        for result_file in result_files:
            try:
                with open(result_file, "r", encoding="utf-8", errors="replace") as handle:
                    findings.extend(line.strip() for line in handle if line.strip())
            except OSError:
                continue

        print(json.dumps({
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "findings": findings[:500],
            "timed_out": False,
        }))
        return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
