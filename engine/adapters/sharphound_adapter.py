"""Bounded, read-only SharpHound DC-only collection for BloodHound."""
import os
import re
import subprocess
from datetime import datetime
from .base import ToolResult, check_binary, run

def scan(target: str) -> ToolResult:
    domain = str(target or "").strip().rstrip(".")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}", domain):
        return ToolResult(tool="SharpHound", target=domain, ok=False, raw_output="", error="Enter the fully qualified Active Directory domain, such as example.internal.")
    if not check_binary("SharpHound.exe"):
        return ToolResult(tool="SharpHound", target=domain, ok=False, raw_output="", error="SharpHound is not installed. Use Install to download the official Windows release.")

    output_dir = os.path.join(os.path.expanduser("~"), ".oposite", "reports")
    os.makedirs(output_dir, exist_ok=True)
    archive_name = f"sharphound_dc_only_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.zip"
    cmd = ["SharpHound.exe", "-c", "DCOnly", "-d", domain, "--stealth", "--memcache", "--outputdirectory", output_dir, "--zipfilename", archive_name]
    try:
        proc = run(cmd, timeout=300)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="SharpHound", target=domain, ok=False, raw_output="", error="SharpHound DC-only collection exceeded 300 seconds and was stopped.")
    except Exception:
        return ToolResult(tool="SharpHound", target=domain, ok=False, raw_output="", error="SharpHound could not be started. Check the local installation and .NET runtime.")

    output = proc.stdout or ""
    archive_path = os.path.join(output_dir, archive_name)
    if proc.returncode == 0 and os.path.isfile(archive_path):
        findings = [x.strip() for x in output.splitlines() if x.strip()]
        findings.append(f"Collection archive saved locally: {archive_path}")
        return ToolResult(tool="SharpHound", target=domain, ok=True, raw_output=output, findings=findings)
    error = proc.stderr.strip() or (f"SharpHound exited with code {proc.returncode}." if proc.returncode else "SharpHound completed but the expected collection archive was not created.")
    return ToolResult(tool="SharpHound", target=domain, ok=False, raw_output=output, findings=[x.strip() for x in output.splitlines() if x.strip()], error=error)
