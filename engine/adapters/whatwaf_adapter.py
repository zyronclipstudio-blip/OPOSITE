"""Adapter for WhatWaf - WAF detection + bypass-technique testing.

wafw00f (already in OPOSITE) only identifies which firewall is in
front of a site. WhatWaf goes a step further and tries known payload-
encoding tricks to see if that firewall can actually be slipped past -
useful once you already know a WAF is there and want to know how
solid it really is.
"""

import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("whatwaf"):
        return ToolResult(
            tool="whatwaf", target=target, ok=False, raw_output="",
            error=("WhatWaf is not installed. Install from: "
                   "https://github.com/Ekultek/WhatWaf"),
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    try:
        proc = run(["whatwaf", "-u", base_url], timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="whatwaf", target=target, ok=False, raw_output="",
            error="The WAF bypass check took longer than 90 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="whatwaf", target=target, ok=False, raw_output="", error=str(e))

    findings = [
        line.strip() for line in proc.stdout.splitlines()
        if line.strip() and not line.strip().startswith(("[*]", "____"))
    ]
    if not findings:
        findings.append(f"No WAF bypass found for {target} with the techniques tried.")

    return ToolResult(
        tool="whatwaf",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
