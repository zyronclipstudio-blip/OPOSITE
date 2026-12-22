"""Adapter for naabu - fast port scanning.

A much faster alternative to nmap for the initial "what ports are
open" question, trading deep service detection for speed - good as
a quick first pass before a full nmap scan.
"""

import re
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("naabu"):
        return ToolResult(
            tool="naabu", target=target, ok=False, raw_output="",
            error=("naabu is not installed. Install with: go install -v "
                   "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"),
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"ports", "top_ports", "rate", "service_discovery"}:
        return ToolResult(tool="naabu", target=target, ok=False, raw_output="", error="Unsupported Naabu options were supplied.")

    ports = options.get("ports")
    top_ports = options.get("top_ports", "100")
    rate = options.get("rate")
    service_discovery = options.get("service_discovery", False)
    if ports is not None:
        if not isinstance(ports, str) or not re.fullmatch(r"\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*", ports):
            return ToolResult(tool="naabu", target=target, ok=False, raw_output="", error="Naabu ports must be comma-separated TCP ports or ascending ranges.")
        for item in ports.split(","):
            parts = [int(part) for part in item.split("-")]
            if any(port < 1 or port > 65535 for port in parts) or (len(parts) == 2 and parts[0] > parts[1]):
                return ToolResult(tool="naabu", target=target, ok=False, raw_output="", error="Naabu ports must be between 1 and 65535, with ranges in ascending order.")
        if "top_ports" in options:
            return ToolResult(tool="naabu", target=target, ok=False, raw_output="", error="Choose explicit ports or a top-port profile, not both.")
    if not isinstance(top_ports, str) or top_ports not in {"100", "1000", "full"}:
        return ToolResult(tool="naabu", target=target, ok=False, raw_output="", error="Naabu top-port profile must be 100, 1000, or full.")
    if rate is not None and (isinstance(rate, bool) or not isinstance(rate, int) or not 25 <= rate <= 1000):
        return ToolResult(tool="naabu", target=target, ok=False, raw_output="", error="Naabu rate must be between 25 and 1000 probes per second.")
    if not isinstance(service_discovery, bool):
        return ToolResult(tool="naabu", target=target, ok=False, raw_output="", error="Naabu service discovery must be true or false.")

    # The default scan remains the existing top-100 TCP profile. New modes
    # are explicit and bounded; no custom binary flags or arbitrary inputs.
    command = ["naabu", "-host", target, "-silent", "-skip-host-discovery"]
    if ports:
        command.extend(["-p", ports])
    elif top_ports == "full":
        command.extend(["-p", "-"])
    else:
        command.extend(["-top-ports", top_ports])
    if rate is not None:
        command.extend(["-rate", str(rate)])
    if service_discovery:
        command.append("-sD")
    timeout = 240 if top_ports == "full" else (120 if ports or top_ports == "1000" else 60)

    try:
        # -skip-host-discovery avoids a preliminary ping gate that can
        # incorrectly skip targets that block ICMP.
        proc = run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="naabu", target=target, ok=False, raw_output="",
            error="The fast port scan took longer than 60 seconds and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="naabu", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    return ToolResult(
        tool="naabu",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
