"""
Audit wizard: the zero-typing path. Instead of remembering individual
phrases, a tester types one word ("audit"), answers a couple of quick
questions, and OPOSITE runs a sensible bundle of real scans for them.

This does NOT weaken Guardian's safety rules to get there:
  - The target still has to be in authorized scope - the hard gate
    runs exactly the same way it does for a single typed command.
  - Every operation in the bundle is listed up front, with its real
    risk level, before anything runs.
  - The person still has to explicitly say yes to that whole,
    fully-previewed bundle - this isn't "skip confirmation", it's one
    confirmation that covers an upfront, complete preview instead of
    asking the same question once per tool.
"""

from dataclasses import dataclass

from parser.dictionary import Intent
from parser.explanations import get_explanation
from guardian import guardian
from engine import registry, installer
from reporting.formatter import format_result
from reporting import history
from reporting.health_score import compute_for_target, format_health_score

# tool name -> real risk level, taken from the actual phrase patterns
# for that tool in parser/dictionary.py - never invented here.
_RISK_BY_TOOL = {
    "subdomain_scan": "passive",
    "fast_port_scan": "active",
    "tls_scan": "passive",
    "headers_scan": "passive",
    "vuln_scan": "active",
    "directory_scan": "active",
    "secret_scan": "passive",
    "waf_scan": "passive",
    "tech_scan": "passive",
    "web_scan": "active",
    "xss_scan": "active",
    "sqli_scan": "intrusive",
    "cors_scan": "passive",
    "jwt_scan": "active",
    "cms_scan": "passive",
}

_BUNDLES = {
    "quick": ["subdomain_scan", "fast_port_scan", "tls_scan", "headers_scan"],
    "standard": ["subdomain_scan", "fast_port_scan", "tls_scan", "headers_scan",
                 "vuln_scan", "directory_scan", "secret_scan", "waf_scan", "tech_scan"],
    "deep": ["subdomain_scan", "fast_port_scan", "tls_scan", "headers_scan",
             "vuln_scan", "directory_scan", "secret_scan", "waf_scan", "tech_scan",
             "web_scan", "xss_scan", "sqli_scan", "cors_scan", "jwt_scan", "cms_scan"],
}

_DEPTH_LABELS = {"1": "quick", "2": "standard", "3": "deep",
                  "quick": "quick", "standard": "standard", "deep": "deep"}


def _make_intent(tool: str, target: str) -> Intent:
    exp = get_explanation(tool)
    description = exp.name if exp else f"Run {tool} against {target}"
    return Intent(
        tool=tool, target=target, description=description,
        risk=_RISK_BY_TOOL.get(tool, "active"),
        raw_phrase=f"(audit wizard) {tool} {target}",
    )


def preview_bundle(target: str, depth: str) -> str:
    tools = _BUNDLES[depth]
    lines = [
        "",
        "-" * 50,
        f"AUDIT PREVIEW - {depth} depth, target: {target}",
        "-" * 50,
        f"This will run {len(tools)} operations:",
    ]
    for tool in tools:
        exp = get_explanation(tool)
        name = exp.name if exp else tool
        risk = _RISK_BY_TOOL.get(tool, "active").upper()
        lines.append(f"  - [{risk}] {name}")
    lines.append("-" * 50)
    return "\n".join(lines)


def run_audit(target: str, depth: str, confirm_callback, confirm_install_callback,
              print_fn=print) -> None:
    """
    Runs the real bundle of scans for this depth against this target.
    confirm_callback here is used exactly once, for the whole
    previewed bundle - not per tool - since the bundle was already
    shown in full above. Scope is still checked per tool regardless
    (the hard gate is never skipped).
    """
    tools = _BUNDLES[depth]

    print_fn(preview_bundle(target, depth))
    if not confirm_callback(f"Run all {len(tools)} operations against {target}?"):
        print_fn("\nAudit cancelled - nothing was run.")
        return

    for tool in tools:
        intent = _make_intent(tool, target)

        # Scope is still a hard gate, checked for real, every time -
        # this is never skipped just because the bundle was confirmed.
        if not guardian.check_scope(target):
            print_fn(f"\n[GUARDIAN] BLOCKED: '{target}' is not in your authorized scope.")
            print_fn("Add it first with: authorize " + target)
            return

        binary = registry.binary_for(tool)
        if binary and not installer.offer_install(binary, confirm_callback=confirm_install_callback):
            history.record(tool, target, intent.raw_phrase, "error", f"{binary} not available")
            continue

        print_fn(f"\nRunning: {intent.description} ...")
        result = registry.run(tool, target)
        print_fn(format_result(result))

        outcome = "completed" if result.ok else "error"
        summary = f"{len(result.findings)} finding(s)" if result.ok else result.error
        history.record(tool, target, intent.raw_phrase, outcome, summary)

    score = compute_for_target(target)
    print_fn(format_health_score(score, target))
    print_fn("\nAudit complete.")
