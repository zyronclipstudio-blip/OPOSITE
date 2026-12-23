"""Adapter for altdns - subdomain permutation discovery.

Takes the subdomains already found for a domain and generates likely
variations of them (dev-api instead of api, staging-app instead of
app, and similar common patterns), then checks which of those also
resolve - finds subdomains that plain enumeration tools miss because
they were never referenced anywhere public.
"""

import glob
import os
import subprocess
import tempfile

from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("altdns"):
        return ToolResult(
            tool="altdns", target=target, ok=False, raw_output="",
            error="altdns is not installed. Install with: pip install py-altdns",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"resolve"}:
        return ToolResult(tool="altdns", target=target, ok=False, raw_output="", error="Unsupported altdns options were supplied.")
    resolve = options.get("resolve", True)
    if not isinstance(resolve, bool):
        return ToolResult(tool="altdns", target=target, ok=False, raw_output="", error="The resolve option must be true or false.")

    subdomains_file = None
    output_file = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            # altdns needs a seed list of known subdomains to permute from -
            # start from the base domain itself plus common starting points.
            f.write(f"{target}\nwww.{target}\napi.{target}\napp.{target}\n")
            subdomains_file = f.name

        output_file = subdomains_file + ".out"

        try:
            command = ["altdns", "-i", subdomains_file, "-o", output_file]
            if resolve:
                command.extend(["-r", "-s", output_file + ".resolved"])
            proc = run(command, timeout=90)
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="altdns", target=target, ok=False, raw_output="",
                error="The subdomain permutation check took longer than 90 seconds and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="altdns", target=target, ok=False, raw_output="", error=str(e))

        result_path = output_file + ".resolved" if resolve else output_file
        findings = []
        if os.path.exists(result_path):
            with open(result_path, "r", errors="replace") as f:
                findings = [line.strip() for line in f if line.strip()]

        if not findings:
            findings.append("No additional subdomain permutations were generated or resolved.")

        return ToolResult(
            tool="altdns", target=target, ok=proc.returncode == 0,
            raw_output=proc.stdout, findings=findings,
            error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
        )
    finally:
        for p in glob.glob((subdomains_file or "") + "*") + glob.glob((output_file or "") + "*"):
            try:
                os.remove(p)
            except OSError:
                pass
