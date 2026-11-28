"""
Formats a ToolResult into clean, human-readable terminal output —
pairing raw findings with the plain-English explanation of what the
tool does, and being explicit about confirmed vs. needs-verification.
"""

from parser.explanations import get_explanation


def format_result(result) -> str:
    """result: engine.adapters.base.ToolResult"""
    lines = []

    exp = get_explanation(_tool_to_intent_key(result.tool))
    if exp:
        lines.append(f"\n{exp.name}")
        lines.append(exp.why_it_matters)

    lines.append("")
    lines.append("-" * 50)

    if not result.ok and result.error:
        lines.append(f"  Could not complete: {result.error}")
        lines.append("-" * 50)
        return "\n".join(lines)

    if not result.findings:
        lines.append(f"  No findings for {result.target}.")
        lines.append("  (A clean result is a real result - nothing suspicious found.)")
    else:
        lines.append(f"  Findings for {result.target}:  (needs manual verification)")
        lines.append("")
        for f in result.findings[:25]:  # cap noisy output
            if isinstance(f, dict):
                lines.append(f"  - {_format_dict_finding(f)}")
            else:
                lines.append(f"  - {f}")
        if len(result.findings) > 25:
            lines.append(f"  ... and {len(result.findings) - 25} more (see full report)")

    lines.append("-" * 50)
    lines.append(
        "  Note: these are detected patterns, not confirmed vulnerabilities."
        "\n  Always verify manually before reporting anything."
    )

    return "\n".join(lines)


def _format_dict_finding(f: dict) -> str:
    # nuclei-style findings
    if "severity" in f:
        return f"[{f['severity'].upper()}] {f.get('name', f.get('template', ''))} - {f.get('matched_at', '')}"
    # gitleaks-style findings
    if "rule" in f:
        return f"{f['rule']} in {f.get('file', 'unknown file')} (line {f.get('line', '?')})"
    return str(f)


def _tool_to_intent_key(tool_name: str) -> str:
    """Map adapter tool name (e.g. 'nmap') back to the intent key used
    in explanations.py (e.g. 'port_scan'), since they're named differently."""
    mapping = {
        "nmap": "port_scan",
        "subfinder": "subdomain_scan",
        "nuclei": "vuln_scan",
        "gitleaks": "secret_scan",
    }
    return mapping.get(tool_name, tool_name)
