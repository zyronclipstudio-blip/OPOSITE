"""Read-only local Windows system and user context enumeration via WinPEAS."""
import subprocess
from .base import ToolResult, check_binary, run

def scan(_target: str | None = None) -> ToolResult:
    label = "This PC"
    if not check_binary("winPEASany_ofs.exe"):
        return ToolResult(tool="WinPEAS", target=label, ok=False, raw_output="", error="WinPEAS is not installed. Use Install to download the official Windows release.")
    # Restrict to the documented systeminfo and userinfo checks. Do not run
    # credential searches, domain-wide checks, optional downloads, or full mode.
    try:
        proc = run(["winPEASany_ofs.exe", "systeminfo", "userinfo"], timeout=180)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="WinPEAS", target=label, ok=False, raw_output="", error="The local Windows inventory exceeded 180 seconds and was stopped.")
    except Exception:
        return ToolResult(tool="WinPEAS", target=label, ok=False, raw_output="", error="WinPEAS could not be started. Check the local .NET runtime and installation.")
    output = proc.stdout or ""
    return ToolResult(tool="WinPEAS", target=label, ok=proc.returncode == 0, raw_output=output, findings=[x.strip() for x in output.splitlines() if x.strip()], error=(proc.stderr.strip() or f"WinPEAS exited with code {proc.returncode}.") if proc.returncode else "")
