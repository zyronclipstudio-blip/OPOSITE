"""Adapter for theHarvester - OSINT email and host discovery.

Gathers emails, names, subdomains, and IPs tied to an organization
from public sources (search engines, certificate transparency logs,
etc.) - the recon step that happens before anything else.
"""

import json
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


def scan(target: str, options: dict | None = None) -> ToolResult:
    binary = _find_binary()
    if binary is None:
        return ToolResult(
            tool="theharvester", target=target, ok=False, raw_output="",
            error="theHarvester is not installed. Install from https://github.com/laramies/theHarvester.",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"sources", "limit"}:
        return ToolResult(tool="theharvester", target=target, ok=False, raw_output="", error="Unsupported theHarvester options were supplied.")
    allowed_sources = {"crtsh", "certspotter"}
    sources = options.get("sources", ["crtsh", "certspotter"])
    limit = options.get("limit")
    if not isinstance(sources, list) or not sources or any(not isinstance(item, str) or item not in allowed_sources for item in sources) or len(sources) != len(set(sources)):
        return ToolResult(tool="theharvester", target=target, ok=False, raw_output="", error="Choose crtsh, certspotter, or both as passive sources.")
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit not in {50, 100, 250, 500}):
        return ToolResult(tool="theharvester", target=target, ok=False, raw_output="", error="theHarvester result limit must be 50, 100, 250, or 500.")

    output_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as tmp:
            output_path = tmp.name
        # strip extension - theHarvester appends it itself based on -f
        base_path = output_path[:-4] if output_path.endswith(".csv") else output_path
        command = [binary, "-d", target, "-b", ",".join(sources), "-f", base_path]
        if limit is not None:
            command.extend(["-l", str(limit)])

        try:
            proc = run(
                # Start with free passive providers so a default scan does not
                # require API keys or fan out to dozens of third parties.
                command,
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
        source_failures = []
        evidence_status = None
        jsonl_path = base_path + ".jsonl"

        try:
            with open(jsonl_path, encoding="utf-8") as report:
                for line in report:
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if record.get("type") == "summary":
                        evidence_status = record.get("evidence_status")
                        for source in record.get("source_executions", []):
                            if source.get("status") not in ("completed", "success"):
                                name = source.get("source", "unknown")
                                reason = source.get("stop_reason") or source.get("error_type") or "incomplete"
                                source_failures.append(f"{name}: {reason}")
                    elif record.get("value") is not None:
                        kind = record.get("type", "finding")
                        value = str(record["value"])
                        sources = record.get("sources") or []
                        attribution = f" (sources: {', '.join(sources)})" if sources else ""
                        findings.append(f"{kind}: {value}{attribution}")
        except FileNotFoundError:
            pass
        except (OSError, json.JSONDecodeError, TypeError, AttributeError) as exc:
            return ToolResult(
                tool="theharvester", target=target, ok=False, raw_output=proc.stdout,
                error=f"Could not parse theHarvester JSONL report: {exc}",
            )

        if evidence_status and evidence_status != "complete":
            findings.insert(0, f"Evidence status: {evidence_status}")
        if source_failures:
            findings.extend(f"Source incomplete: {failure}" for failure in source_failures)

        report_missing = not os.path.exists(jsonl_path)
        if report_missing:
            findings.append("TheHarvester did not produce its expected JSONL report.")

        complete = evidence_status == "complete" and not source_failures and not report_missing
        error = ""
        if proc.returncode != 0:
            error = proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode}."
        elif not complete:
            error = "TheHarvester returned incomplete evidence. " + "; ".join(source_failures or ["JSONL report missing."])

        return ToolResult(
            tool="theharvester",
            target=target,
            ok=proc.returncode == 0 and complete,
            raw_output=proc.stdout,
            findings=findings,
            error=error,
        )
    finally:
        for suffix in (".csv", ".jsonl", ".xml", ".json"):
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
