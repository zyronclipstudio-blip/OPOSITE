"""Read-only Active Directory Kerberos delegation discovery via Impacket."""
import os
import re
import subprocess
from .base import ToolResult, check_binary, run

def scan(target: str) -> ToolResult:
    domain = str(target or "").strip().rstrip(".")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}", domain):
        return ToolResult(tool="findDelegation", target=domain, ok=False, raw_output="", error="Enter the fully qualified Active Directory domain, such as example.internal.")
    if not os.environ.get("KRB5CCNAME"):
        return ToolResult(tool="findDelegation", target=domain, ok=False, raw_output="", error="No Kerberos ticket cache is configured. Set KRB5CCNAME to an existing authorized ticket cache; OPOSITE will not ask for or store a password.")
    if not check_binary("findDelegation.py"):
        return ToolResult(tool="findDelegation", target=domain, ok=False, raw_output="", error="Impacket is not installed. Install it with: python -m pip install impacket")
    cmd = ["findDelegation.py", f"{domain}/", "-k", "-no-pass", "-target-domain", domain]
    try:
        proc = run(cmd, timeout=180)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="findDelegation", target=domain, ok=False, raw_output="", error="AD delegation discovery exceeded 180 seconds and was stopped.")
    except Exception:
        return ToolResult(tool="findDelegation", target=domain, ok=False, raw_output="", error="Impacket findDelegation could not be started. Check the local installation.")
    output = proc.stdout or ""
    return ToolResult(tool="findDelegation", target=domain, ok=proc.returncode == 0, raw_output=output, findings=[x.strip() for x in output.splitlines() if x.strip()], error=(proc.stderr.strip() or f"findDelegation exited with code {proc.returncode}.") if proc.returncode else "")
