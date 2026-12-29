"""Read-only Microsoft SQL Server reconnaissance using SQLRecon."""
import ipaddress
import re
import subprocess
from .base import ToolResult, check_binary, run

def _valid_host(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}", value))

def _run_readonly(target: str, args, module: str) -> ToolResult:
    host = str(target or "").strip().rstrip(".")
    if not _valid_host(host):
        return ToolResult(tool="SQLRecon", target=host, ok=False, raw_output="", error="Enter one SQL Server hostname or IP address, not a URL or a host list.")
    if not check_binary("SQLRecon.exe"):
        return ToolResult(tool="SQLRecon", target=host, ok=False, raw_output="", error="SQLRecon is not installed. Use Install to download the official Windows release.")
    cmd = ["SQLRecon.exe", *args(host)]
    try:
        proc = run(cmd, timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="SQLRecon", target=host, ok=False, raw_output="", error=f"SQLRecon {module} enumeration exceeded 120 seconds and was stopped.")
    except Exception:
        return ToolResult(tool="SQLRecon", target=host, ok=False, raw_output="", error="SQLRecon could not be started. Check the local Windows installation.")
    output = proc.stdout or ""
    return ToolResult(tool="SQLRecon", target=host, ok=proc.returncode == 0, raw_output=output, findings=[x.strip() for x in output.splitlines() if x.strip()], error=(proc.stderr.strip() or f"SQLRecon exited with code {proc.returncode}.") if proc.returncode else "")

def scan_info(target: str) -> ToolResult:
    return _run_readonly(target, lambda host: ["/e:Info", f"/h:{host}"], "server information")

def scan_links(target: str) -> ToolResult:
    return _run_readonly(target, lambda host: ["/a:WinToken", f"/h:{host}", "/m:Links"], "linked-server")

def scan_impersonation(target: str) -> ToolResult:
    return _run_readonly(target, lambda host: ["/a:WinToken", f"/h:{host}", "/m:Impersonate"], "impersonation-permission")


def scan_databases(target: str) -> ToolResult:
    return _run_readonly(target, lambda host: ["/a:WinToken", f"/h:{host}", "/m:Databases"], "database inventory")

def scan_users(target: str) -> ToolResult:
    return _run_readonly(target, lambda host: ["/a:WinToken", f"/h:{host}", "/m:Users"], "database user inventory")

def scan_audit_status(target: str) -> ToolResult:
    return _run_readonly(target, lambda host: ["/a:WinToken", f"/h:{host}", "/m:AuditStatus"], "audit status")

def scan_rpc_status(target: str) -> ToolResult:
    return _run_readonly(target, lambda host: ["/a:WinToken", f"/h:{host}", "/m:CheckRpc"], "linked-server RPC status")

def scan_whoami(target: str) -> ToolResult:
    return _run_readonly(target, lambda host: ["/a:WinToken", f"/h:{host}", "/m:Whoami"], "current SQL privileges")


def scan_spns(target: str) -> ToolResult:
    domain = str(target or "").strip().rstrip(".")
    if not _valid_host(domain):
        return ToolResult(tool="SQLRecon", target=domain, ok=False, raw_output="", error="Enter the fully qualified Active Directory domain, such as example.internal.")
    if not check_binary("SQLRecon.exe"):
        return ToolResult(tool="SQLRecon", target=domain, ok=False, raw_output="", error="SQLRecon is not installed. Use Install to download the official Windows release.")
    try:
        proc = run(["SQLRecon.exe", "/e:SqlSpns", f"/d:{domain}"], timeout=120)
    except subprocess.TimeoutExpired:
        return ToolResult(tool="SQLRecon", target=domain, ok=False, raw_output="", error="SQL SPN enumeration exceeded 120 seconds and was stopped.")
    except Exception:
        return ToolResult(tool="SQLRecon", target=domain, ok=False, raw_output="", error="SQLRecon could not be started. Check the local Windows installation.")
    output = proc.stdout or ""
    return ToolResult(tool="SQLRecon", target=domain, ok=proc.returncode == 0, raw_output=output, findings=[x.strip() for x in output.splitlines() if x.strip()], error=(proc.stderr.strip() or f"SQLRecon exited with code {proc.returncode}.") if proc.returncode else "")
