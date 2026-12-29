"""Read-only Active Directory Certificate Services template discovery."""
import os
import re
import subprocess
from .base import ToolResult, check_binary, run

def scan(target: str) -> ToolResult:
    host = str(target or "").strip().rstrip(".")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}", host):
        return ToolResult(tool="certipy", target=host, ok=False, raw_output="", error="Enter the fully qualified domain-controller hostname, such as dc01.example.internal.")
    if not os.environ.get("KRB5CCNAME"):
        return ToolResult(tool="certipy", target=host, ok=False, raw_output="", error="No Kerberos ticket cache is configured. Set KRB5CCNAME to an existing authorized ticket cache; OPOSITE will not ask for or store a password.")
    if not check_binary("certipy"):
        return ToolResult(tool="certipy", target=host, ok=False, raw_output="", error="Certipy is not installed. Install it with: python -m pip install certipy-ad")
    cmd = ["certipy", "find", "-target", host, "-k", "-no-pass", "-dc-only", "-enabled", "-vulnerable", "-stdout"]
    try:
        proc = run(cmd, timeout=180)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="certipy", target=host, ok=False, raw_output="", error="The AD CS discovery exceeded 180 seconds and was stopped.")
    except Exception:
        return ToolResult(tool="certipy", target=host, ok=False, raw_output="", error="Certipy could not be started. Check the local installation.")
    output = proc.stdout or ""
    return ToolResult(tool="certipy", target=host, ok=proc.returncode == 0, raw_output=output, findings=[x.strip() for x in output.splitlines() if x.strip()], error=(proc.stderr.strip() or f"Certipy exited with code {proc.returncode}.") if proc.returncode else "")
