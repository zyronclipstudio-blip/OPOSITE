"""Adapter for theHarvester - OSINT email and host discovery.

Gathers emails, names, subdomains, and IPs tied to an organization
from public sources (search engines, certificate transparency logs,
etc.) - the recon step that happens before anything else.
"""

import csv
import os
import subprocess
import tempfile
from .base import ToolResult, check_binary, run

_BINARY_NAMES = ("theHarvester", "theharvester")


def _find_binary() -> str | None:
    for name in _BINARY_NAMES:
        if check_binary(name):
            return name
    return None


def scan(target: str) -> ToolResult:
    binary = _find_binary()
    if binary is None:
        return ToolResult(
            tool="theharvester", target=target, ok=False, raw_output="",
            error="theHarvester is not installed. Install with: pip install theHarvester",
        )

    output_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as tmp:
            output_path = tmp.name
        # strip extension - theHarvester appends it itself based on -f
        base_path = output_path[:-4] if output_path.endswith(".csv") else output_path

        try:
            proc = run(
                [binary, "-d", target, "-b", "all", "-f", base_path],
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="theharvester", target=target, ok=False, raw_output="",
                error="The OSINT search took longer than 120 seconds and was stopped.",
            )
        except Exception as e:
            return ToolResult(tool="theharvester", target=target, ok=False, raw_output="", error=str(e))

        findings = []
        csv_path = base_path + ".csv"
        try:
            with open(csv_path, newline="") as f:
                reader = csv.reader(f)
                next(reader, None)  # skip header if present
                for row in reader:
                    if row:
                        findings.append(", ".join(row))
        except FileNotFoundError:
            pass

        return ToolResult(
            tool="theharvester",
            target=target,
            ok=proc.returncode == 0,
            raw_output=proc.stdout,
            findings=findings,
            error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
        )
    finally:
        for suffix in (".csv", ".xml", ".json"):
            path = (output_path[:-4] if output_path and output_path.endswith(".csv") else output_path or "") + suffix
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
        if output_path and os.path.exists(output_path):
            try:
                os.remove(output_path)
            except OSError:
                pass
