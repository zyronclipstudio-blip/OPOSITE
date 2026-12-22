"""Adapter for CloudBrute - bounded multi-cloud asset discovery."""

import os
import subprocess
import tempfile

from .base import ToolResult, check_binary, run

_WORDLIST = "/opt/cloudbrute/data/storage_small.txt"
_CONFIG_DIR = "/opt/cloudbrute/config"
_ALLOWED_PROVIDERS = {
    "amazon", "google", "microsoft", "digitalocean", "alibaba", "vultr", "linode",
}


def scan(target: str, options: dict | None = None) -> ToolResult:
    """Target is an authorized organization domain or company keyword."""
    if not check_binary("cloudbrute"):
        return ToolResult(
            tool="cloudbrute", target=target, ok=False, raw_output="",
            error="CloudBrute is not installed. Install from: https://github.com/0xsha/CloudBrute",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"mode", "provider"}:
        return ToolResult(tool="cloudbrute", target=target, ok=False, raw_output="", error="Unsupported CloudBrute options were supplied.")
    mode = options.get("mode", "storage")
    provider = options.get("provider")
    if not isinstance(mode, str) or mode not in {"storage", "app"}:
        return ToolResult(tool="cloudbrute", target=target, ok=False, raw_output="", error="CloudBrute mode must be storage or app.")
    if provider is not None and (not isinstance(provider, str) or provider not in _ALLOWED_PROVIDERS):
        return ToolResult(tool="cloudbrute", target=target, ok=False, raw_output="", error="Choose a supported provider: Amazon, Google, Microsoft, DigitalOcean, Alibaba, Vultr, or Linode.")

    if not os.path.isfile(_WORDLIST) or not os.path.isfile(os.path.join(_CONFIG_DIR, "config.yaml")):
        return ToolResult(tool="cloudbrute", target=target, ok=False, raw_output="", error="CloudBrute wordlist/config assets are missing from the tools image.")

    output_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tmp:
            output_path = tmp.name
        command = [
            "cloudbrute", "-d", target, "-k", target,
            "-w", _WORDLIST, "-C", _CONFIG_DIR,
            "-m", mode, "-t", "10", "-T", "5",
            "-o", output_path,
        ]
        if provider:
            command.extend(["-c", provider])
        proc = run(command, timeout=90)
        file_output = ""
        if output_path and os.path.isfile(output_path):
            with open(output_path, "r", encoding="utf-8", errors="replace") as handle:
                file_output = handle.read()
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="cloudbrute", target=target, ok=False, raw_output="",
            error="The bounded cloud asset search took longer than 90 seconds and was stopped.",
        )
    except Exception as exc:
        return ToolResult(tool="cloudbrute", target=target, ok=False, raw_output="", error=str(exc))
    finally:
        if output_path and os.path.isfile(output_path):
            try:
                os.remove(output_path)
            except OSError:
                pass

    raw_output = file_output or proc.stdout
    findings = [line.strip() for line in raw_output.splitlines() if line.strip()]
    if not findings:
        findings.append(f"No {mode} resources found for '{target}' in the selected CloudBrute scope.")

    return ToolResult(
        tool="cloudbrute", target=target, ok=proc.returncode == 0,
        raw_output=raw_output, findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
