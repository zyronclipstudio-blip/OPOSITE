"""Single-host Windows share and interesting-file discovery with Snaffler."""
import re
import subprocess
from .base import ToolResult, check_binary, run

def scan(target: str) -> ToolResult:
    host = str(target or "").strip().rstrip(".")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}", host):
        return ToolResult(tool="Snaffler", target=host, ok=False, raw_output="", error="Enter one fully qualified Windows host name, such as files01.example.internal.")
    if not check_binary("Snaffler.exe"):
        return ToolResult(tool="Snaffler", target=host, ok=False, raw_output="", error="Snaffler is not installed. Use Install to download the official Windows release.")
    # -n limits discovery to this one host. -s streams results; Data verbosity
    # suppresses routine chatter. No -m option is supplied, so files are not copied.
    cmd = ["Snaffler.exe", "-n", host, "-s", "-v", "data", "-x", "8"]
    try:
        proc = run(cmd, timeout=300)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="Snaffler", target=host, ok=False, raw_output="", error="Single-host share/file discovery exceeded 300 seconds and was stopped.")
    except Exception:
        return ToolResult(tool="Snaffler", target=host, ok=False, raw_output="", error="Snaffler could not be started. Check the local Windows installation and domain logon context.")
    output = proc.stdout or ""
    return ToolResult(tool="Snaffler", target=host, ok=proc.returncode == 0, raw_output=output, findings=[x.strip() for x in output.splitlines() if x.strip()], error=(proc.stderr.strip() or f"Snaffler exited with code {proc.returncode}.") if proc.returncode else "")
