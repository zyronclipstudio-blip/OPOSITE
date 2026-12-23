"""Adapter for nmap - port/service scanning."""

import re
import subprocess
from .base import ToolResult, check_binary, run


def _build_command(target: str, options: dict | None = None) -> tuple[list[str], int]:
    """Build Nmap argv from a strict allow-list of typed, non-shell options."""
    if options is None:
        options = {}
    allowed = {"port_spec", "ports", "top_ports", "transport", "service_detection", "os_detection", "timing"}
    if not isinstance(options, dict) or set(options) - allowed:
        raise ValueError("Unsupported Nmap options were supplied.")

    port_spec = options.get("port_spec", "top")
    transport = options.get("transport", "tcp")
    timing = options.get("timing", 4)
    if not isinstance(port_spec, str) or port_spec not in {"top", "all", "explicit"}:
        raise ValueError("Choose top ports, all ports, or an explicit port list.")
    if not isinstance(transport, str) or transport not in {"tcp", "udp"}:
        raise ValueError("Nmap transport must be TCP or UDP.")
    if isinstance(timing, bool) or not isinstance(timing, int) or timing not in {2, 3, 4}:
        raise ValueError("Nmap timing must be slow, normal, or fast (T2–T4).")

    command = ["nmap", f"-T{timing}", "-Pn"]
    if transport == "udp":
        command.append("-sU")
    for key in ("service_detection", "os_detection"):
        if key in options and not isinstance(options[key], bool):
            raise ValueError(f"{key} must be a true/false option.")
    if options.get("service_detection"):
        command.append("-sV")
    if options.get("os_detection"):
        command.append("-O")

    timeout = 90
    if port_spec == "all":
        command.append("-p-")
        timeout = 240 if transport == "tcp" else 270
    elif port_spec == "explicit":
        ports = options.get("ports")
        if not isinstance(ports, str) or not re.fullmatch(r"\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*", ports):
            raise ValueError("The explicit port list is invalid.")
        for item in ports.split(","):
            parts = [int(part) for part in item.split("-")]
            if any(port < 1 or port > 65535 for port in parts) or (len(parts) == 2 and parts[0] > parts[1]):
                raise ValueError("Ports must be between 1 and 65535, with ranges in ascending order.")
        command.extend(["-p", ports])
        timeout = 120 if transport == "tcp" else 180
    else:
        top_ports = options.get("top_ports", 20)
        if isinstance(top_ports, bool) or not isinstance(top_ports, int) or not 1 <= top_ports <= 1000:
            raise ValueError("The top-port count must be between 1 and 1000.")
        command.extend(["--top-ports", str(top_ports)])
        timeout = 120 if transport == "udp" else 90

    if options.get("service_detection"):
        timeout = min(270, timeout + 60)
    if options.get("os_detection"):
        timeout = min(270, timeout + 30)
    command.append(target)
    return command, timeout


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("nmap"):
        return ToolResult(
            tool="nmap", target=target, ok=False, raw_output="",
            error="nmap is not installed. Install it with: sudo apt install nmap",
        )

    # The default remains the same fast top-20 TCP check. Explicit
    # operation modifiers are translated to a fixed allow-list of argv
    # values, never interpreted as shell text.
    try:
        command, timeout = _build_command(target, options)
    except ValueError as exc:
        return ToolResult(tool="nmap", target=target, ok=False, raw_output="", error=str(exc))

    try:
        proc = run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="nmap", target=target, ok=False, raw_output="",
            error=(
                "The scan exceeded its configured time limit and was stopped. This "
                "can happen on targets that filter or rate-limit scan "
                "traffic. Try again, or scan a smaller, known-reachable "
                "target first to confirm things are working."
            ),
        )
    except Exception as e:
        return ToolResult(tool="nmap", target=target, ok=False, raw_output="", error=str(e))

    # Belt and suspenders on top of -Pn above: if nmap still couldn't
    # reach the host at all, say so plainly instead of reporting a
    # "clean" scan that never actually happened.
    lowered_output = proc.stdout.lower()
    if "0 hosts up" in lowered_output or "host seems down" in lowered_output:
        return ToolResult(
            tool="nmap", target=target, ok=False, raw_output=proc.stdout,
            error=(
                "nmap couldn't reach this target at all (it looked offline "
                "or unreachable from here) - this is not a clean scan, it's "
                "no scan. Double-check the target is right and reachable, "
                "then try again."
            ),
        )

    findings = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if "/tcp" in line or "/udp" in line:
            findings.append(line)

    return ToolResult(
        tool="nmap",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
