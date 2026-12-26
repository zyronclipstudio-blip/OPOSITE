"""Read-only AWS IAM permission mapping using the local CloudFox binary."""
import re
import subprocess
from .base import ToolResult, check_binary, run

def scan_permissions(target: str) -> ToolResult:
    profile = str(target or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", profile):
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="Enter a valid local AWS CLI profile name, such as audit-readonly.")
    if not check_binary("cloudfox"):
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="CloudFox is not installed. Use the Install action to fetch the official Windows release.")
    cmd = ["cloudfox", "aws", "permissions", "--profile", profile]
    try:
        proc = run(cmd, timeout=240)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="AWS IAM permission mapping exceeded 240 seconds and was stopped.")
    except Exception:
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="CloudFox could not be started. Check the local installation and AWS CLI profile.")
    output = proc.stdout or ""
    return ToolResult(tool="cloudfox", target=profile, ok=proc.returncode == 0, raw_output=output, findings=[x.strip() for x in output.splitlines() if x.strip()], error=(proc.stderr.strip() or f"CloudFox exited with code {proc.returncode}.") if proc.returncode else "")


def scan_role_trusts(target: str) -> ToolResult:
    profile = str(target or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", profile):
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="Enter a valid local AWS CLI profile name, such as audit-readonly.")
    if not check_binary("cloudfox"):
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="CloudFox is not installed. Use the Install action to fetch the official Windows release.")
    cmd = ["cloudfox", "aws", "role-trusts", "--profile", profile]
    try:
        proc = run(cmd, timeout=240)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="AWS role-trust enumeration exceeded 240 seconds and was stopped.")
    except Exception:
        return ToolResult(tool="cloudfox", target=profile, ok=False, raw_output="", error="CloudFox could not be started. Check the local installation and AWS CLI profile.")
    output = proc.stdout or ""
    return ToolResult(tool="cloudfox", target=profile, ok=proc.returncode == 0, raw_output=output, findings=[x.strip() for x in output.splitlines() if x.strip()], error=(proc.stderr.strip() or f"CloudFox exited with code {proc.returncode}.") if proc.returncode else "")
