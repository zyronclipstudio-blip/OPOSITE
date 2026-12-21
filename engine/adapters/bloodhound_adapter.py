"""Adapter for BloodHound's data collector (bloodhound-python).

Using credentials the tester already has for an authorized domain,
collects how users, groups, and computers are connected - who can log
in where, who has admin rights on what. This is a COLLECTOR only: it
reads and maps relationships, it does not use any of the discovered
paths to actually gain access.
"""

import glob
import os
import re
import shutil
import subprocess
import tempfile

from .base import ToolResult, check_binary, run

# Expected target format: "user:password@domain", same convention as
# the other authenticated AD tools.
_TARGET_PATTERN = re.compile(r"^(?P<user>[^:]+):(?P<password>[^@]+)@(?P<domain>\S+)$")


def scan(target: str) -> ToolResult:
    if not check_binary("bloodhound-python"):
        return ToolResult(
            tool="bloodhound", target=target, ok=False, raw_output="",
            error="BloodHound collection is local-only. Use a local OPOSITE installation with an authorized domain account; hosted mode does not accept embedded credentials.",
        )

    m = _TARGET_PATTERN.match(target)
    if not m:
        return ToolResult(
            tool="bloodhound", target=target, ok=False, raw_output="",
            error="This needs an authorized account to log in with. Give it as "
                  "'username:password@domain', for example "
                  "'auditor:Secret123@corp.example.com'.",
        )

    user, password, domain = m.group("user"), m.group("password"), m.group("domain")

    with tempfile.TemporaryDirectory(prefix="oposite-bloodhound-") as output_dir:
        output_prefix = os.path.join(output_dir, "bloodhound")
        try:
            proc = run(
                [
                    "bloodhound-python", "-u", user, "-p", password, "-d", domain,
                    "-c", "All", "-op", output_prefix,
                ],
                timeout=180,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="bloodhound", target=target, ok=False, raw_output="",
                error="The domain data collection took longer than 3 minutes and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="bloodhound", target=target, ok=False, raw_output="", error=str(e))

        output_files = glob.glob(output_prefix + "_*.json")
        findings = [f"Collected: {os.path.basename(path)}" for path in output_files]
        if not findings:
            findings.append(
                "No data files were produced - check the account has permission "
                "to read this domain, or look at the raw output for details."
            )
        raw_output = proc.stdout
        error = (
            (proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.")
            if proc.returncode != 0 else ""
        )
        return ToolResult(
            tool="bloodhound",
            target=domain,
            ok=proc.returncode == 0,
            raw_output=raw_output,
            findings=findings,
            error=error,
        )

