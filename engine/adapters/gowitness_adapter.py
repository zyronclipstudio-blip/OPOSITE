"""Adapter for gowitness v3 - bounded website screenshot capture."""

import os
import subprocess
import tempfile

from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("gowitness"):
        return ToolResult(
            tool="gowitness", target=target, ok=False, raw_output="",
            error="gowitness is not installed in the tools image.",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"format", "full_page"}:
        return ToolResult(tool="gowitness", target=target, ok=False, raw_output="", error="Unsupported gowitness options were supplied.")
    screenshot_format = options.get("format", "jpeg")
    full_page = options.get("full_page", False)
    if not isinstance(screenshot_format, str) or screenshot_format not in {"jpeg", "png"}:
        return ToolResult(tool="gowitness", target=target, ok=False, raw_output="", error="Screenshot format must be jpeg or png.")
    if not isinstance(full_page, bool):
        return ToolResult(tool="gowitness", target=target, ok=False, raw_output="", error="Full-page screenshot option must be true or false.")

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    out_dir = tempfile.mkdtemp(prefix="oposite_gowitness_")
    command = [
        "gowitness", "scan", "single", "--url", base_url,
        "--screenshot-path", out_dir,
        "--screenshot-format", screenshot_format,
        "--driver", "gorod",
        "--timeout", "60",
        "--delay", "3",
        "--write-stdout",
    ]
    if full_page:
        command.append("--screenshot-fullpage")

    try:
        proc = run(command, timeout=90)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="gowitness", target=target, ok=False, raw_output="",
            error="The screenshot took longer than 90 seconds and was stopped.",
        )
    except Exception as exc:
        return ToolResult(tool="gowitness", target=target, ok=False, raw_output="", error=str(exc))

    findings = []
    try:
        for name in os.listdir(out_dir):
            findings.append(f"Screenshot saved: {os.path.join(out_dir, name)}")
    except OSError:
        pass

    if not findings:
        findings.append("No screenshot was produced - the target may not have responded or the browser could not start.")

    return ToolResult(
        tool="gowitness",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
