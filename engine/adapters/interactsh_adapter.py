"""Adapter for interactsh-client - out-of-band (OOB) interaction testing.

Generates a unique, disposable URL and listens for any requests that
hit it - the technique used to catch "blind" bugs (like blind SSRF
or blind XXE) that don't show any visible response, but DO quietly
reach out to a URL you control. Give the generated URL to the person
doing the test; they paste it into whatever input they're probing
(an SSRF parameter, an XML field, etc.), and this adapter reports
back if anything calls home to it.
"""

import json
import subprocess
from .base import ToolResult, check_binary, run


def scan(target: str) -> ToolResult:
    if not check_binary("interactsh-client"):
        return ToolResult(
            tool="interactsh-client", target=target, ok=False, raw_output="",
            error=("interactsh-client is not installed. Install with: go install -v "
                   "github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"),
        )

    # Listens for a short, fixed window - this is meant to be paired with
    # the person manually triggering the suspected blind vulnerability
    # (e.g. pasting the generated URL into an SSRF parameter) during
    # that window.
    try:
        proc = run(
            ["interactsh-client", "-json", "-poll-interval", "5", "-eviction", "1"],
            timeout=45,
        )
        output = proc.stdout
    except subprocess.TimeoutExpired as e:
        # Expected - interactsh-client keeps listening until killed, so a
        # timeout here is normal, not a failure. Whatever it printed up to
        # that point (including the generated URL and any interactions) is
        # still on the exception object.
        output = e.stdout or "" if isinstance(e.stdout, str) else (e.stdout or b"").decode(errors="replace")
    except Exception as e:
        return ToolResult(tool="interactsh-client", target=target, ok=False, raw_output="", error=str(e))
    findings = []
    generated_url = None

    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.endswith((".oast.site", ".oast.fun", ".oast.live", ".oast.pro", ".oast.me")):
            generated_url = line
            continue
        try:
            event = json.loads(line)
            if "protocol" in event:
                findings.append(
                    f"Interaction received via {event.get('protocol')} from "
                    f"{event.get('remote-address', 'unknown')}"
                )
        except json.JSONDecodeError:
            continue

    if generated_url:
        findings.insert(0, f"Generated OOB URL: {generated_url}")
    if not findings:
        findings.append(
            "No interaction captured in the listening window. If you haven't "
            "triggered the suspected vulnerability yet with the generated URL, "
            "run this again right after you do."
        )

    return ToolResult(
        tool="interactsh-client",
        target=target,
        ok=True,
        raw_output=output,
        findings=findings,
        error="",
    )
