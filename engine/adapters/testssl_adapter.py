"""Adapter for testssl.sh - TLS/SSL configuration auditing."""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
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

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"checks"}:
        return ToolResult(tool="testssl.sh", target=target, ok=False, raw_output="", error="Unsupported testssl.sh options were supplied.")
    allowed_checks = {
        "protocols": "--protocols",
        "ciphers": "--each-cipher",
        "forward_secrecy": "--forward-secrecy",
        "server_preference": "--server-preference",
        "server_defaults": "--server_defaults",
        "headers": "--headers",
    }
    checks = options.get("checks", [])
    if (
        not isinstance(checks, list)
        or any(not isinstance(item, str) or item not in allowed_checks for item in checks)
        or len(checks) != len(set(checks))
    ):
        return ToolResult(tool="testssl.sh", target=target, ok=False, raw_output="", error="Choose testssl checks from protocols, cipher suites, forward secrecy, server preference, server defaults, or HTTP security headers.")

    # Preserve the default fast profile. Explicit check selections use the
    # tool's single-check mode, avoiding an accidental full scan.
    command = [binary, "--quiet", "--color", "0"]
    timeout = 120
    if checks:
        command.extend(allowed_checks[item] for item in checks)
        if "ciphers" in checks:
            timeout = 240
    else:
        command.append("--fast")
    command.append(host)

    try:
        proc = run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="testssl.sh", target=target, ok=False, raw_output="",
            error="The TLS check exceeded its configured time limit and was stopped.",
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
