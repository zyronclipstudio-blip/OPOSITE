"""Adapter for testssl.sh - TLS/SSL configuration auditing."""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("testssl.sh") and not check_binary("testssl"):
        return ToolResult(
            tool="testssl.sh", target=target, ok=False, raw_output="",
            error=(
                "testssl.sh is not installed. Get it from: "
                "https://testssl.sh (or 'apt install testssl.sh' on "
                "Debian/Kali)."
            ),
        )

    binary = "testssl.sh" if check_binary("testssl.sh") else "testssl"
    host = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        # --quiet, --color 0 keep the output clean and script-parseable.
        # --fast skips some slower checks for a quicker everyday result.
        proc = run([binary, "--quiet", "--color", "0", "--fast", host], timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="testssl.sh", target=target, ok=False, raw_output="",
            error="The TLS check took longer than 120 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="testssl.sh", target=target, ok=False, raw_output="", error=str(e))

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        # testssl.sh output includes lines like "VULNERABLE" or protocol
        # support lines worth surfacing without dumping the entire report.
        if any(k in line for k in ("VULNERABLE", "NOT ok", "not vulnerable", "offered", "SWEET32")):
            findings.append(line)

    return ToolResult(
        tool="testssl.sh",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
