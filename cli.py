#!/usr/bin/env python3
"""
OPOSITE CLI entry point.

Flow for every command:
  1. Parse the English input into a structured Intent (parser/dictionary.py)
     -> if unrecognized, show friendly help, never guess.
  2. Pass the Intent through Guardian (guardian/guardian.py)
     -> scope check (hard gate) + confirm-before-run for risky ops.
  3. If allowed, run the real tool via the registry (engine/registry.py).
  4. Format and display the result with plain-English explanation
     (reporting/formatter.py).
  5. Record it in history (reporting/history.py).
"""

import os
import sys

# Direct CLI launches are local desktop sessions, never cloud workers.
if __name__ == "__main__":
    os.environ["OPOSITE_LOCAL_ONLY"] = "1"

from parser.dictionary import parse, list_supported_phrases
from parser.explanations import format_unrecognized_help, format_help, get_explanation
from parser.topics import resolve_topic as _resolve_topic
from guardian import guardian
from engine import registry, installer
from reporting.formatter import format_result
from reporting import history
from reporting.health_score import compute_for_target, format_health_score
from reporting.audit import run_audit, _DEPTH_LABELS


def _confirm(intent) -> bool:
    """The actual human-in-the-loop prompt Guardian calls into."""
    answer = input("\nProceed with this operation? [y/N]: ").strip().lower()
    return answer in ("y", "yes")


def _confirm_install(prompt_text: str) -> bool:
    """The human-in-the-loop prompt the installer calls into."""
    answer = input(f"\n{prompt_text}").strip().lower()
    return answer in ("y", "yes")


import re

# A few natural ways to ask for the same thing, each mapped to one action.
# The goal: you shouldn't need to remember exact command syntax, just
# describe what you want in whatever words come naturally.

_HELP_PATTERNS = [
    r"^help$", r"^\?$", r"^what can (you|i) do$", r"^what do you do$",
]

# "help" on its own used to dump all ~50 example phrases at once -
# random and useless if you already know which tool you care about.
# "help <tool/topic>" is the useful version: the same per-tool
# explanation "explain <topic>" already gives.
_HELP_TOPIC_PATTERNS = [
    r"^help (with )?(?P<topic>.+)$",
    r"^help me (with )?(?P<topic>.+)$",
]

_HISTORY_ALL_PATTERNS = [
    r"^history$", r"^show (my )?history$", r"^what have i (done|run)( so far)?$",
]

_HISTORY_TOOL_PATTERNS = [
    r"^history (for )?(?P<tool>\S+)$",
    r"^show (my )?history for (?P<tool>\S+)$",
    r"^what have i run with (?P<tool>\S+)$",
]

_AUDIT_PATTERNS = [r"^audit$", r"^run an audit$", r"^do an audit$"]

_HEALTH_SCORE_PATTERNS = [
    r"^(health\s+score|score)\s+(for\s+)?(?P<target>\S+)$",
    r"^what('s| is)\s+(the\s+)?(health\s+)?score\s+for\s+(?P<target>\S+)$",
]

_SCOPE_ADD_PATTERNS = [
    r"^scope add (?P<target>\S+)$",
    r"^add (?P<target>\S+) to (my )?scope$",
    r"^authorize (?P<target>\S+)$",
    r"^i(\'m| am)? authorized( to test)? (?P<target>\S+)$",
]

_SCOPE_REMOVE_PATTERNS = [
    r"^scope remove (?P<target>\S+)$",
    r"^remove (?P<target>\S+) from (my )?scope$",
    r"^revoke (authorization for )?(?P<target>\S+)$",
    r"^cancel (authorization for )?(?P<target>\S+)$",
]

_SCOPE_LIST_PATTERNS = [
    r"^scope$", r"^list authorized targets$", r"^(show|what('s| is)) (my )?scope$",
    r"^what('s| is) (in )?my authorized scope$",
    r"^what am i authorized (for|to test)$",
]

_EXPLAIN_PATTERNS = [
    r"^explain (?P<topic>.+)$",
    r"^what('s| is) (a |an )?(?P<topic>.+)$",
    r"^why does (?P<topic>.+) matter$",
]


def _matches_any(text: str, patterns: list[str]) -> re.Match | None:
    for p in patterns:
        m = re.match(p, text)
        if m:
            return m
    return None


def handle_input(raw_input: str, confirm_callback=None, confirm_install_callback=None,
                  input_fn=None, result_callback=None):
    """
    Process one line of input.

    confirm_callback / confirm_install_callback let a caller other than
    the plain terminal (for example, the GUI) supply their own
    yes/no prompt instead of the default blocking input() - the GUI
    passes a function that pops a dialog box instead of freezing on a
    console read. input_fn is the same idea for the audit wizard's
    short follow-up questions (target, depth). result_callback receives
    the parsed Intent and completed ToolResult for desktop workflow UI.
    """
    confirm_callback = confirm_callback or _confirm
    confirm_install_callback = confirm_install_callback or _confirm_install
    input_fn = input_fn or input

    raw_input = raw_input.strip()
    normalized = raw_input.lower().rstrip(".")

    # Special commands - accept several natural phrasings, not one rigid syntax
    help_topic_match = _matches_any(normalized, _HELP_TOPIC_PATTERNS)
    if help_topic_match:
        topic = help_topic_match.group("topic").strip().rstrip("?")
        tool = _resolve_topic(topic)
        if tool:
            print(format_help(tool))
        else:
            print(f"\nI don't know a tool for \"{topic}\" yet.")
            print("Open the Tools panel and search for it there, or try "
                  "naming it more plainly - e.g. \"help sql injection\" or "
                  "\"help port scan\".")
        return

    if _matches_any(normalized, _HELP_PATTERNS):
        print("\nHelp works tool by tool - tell me which one you need.")
        print("Try: \"help sql injection\", \"help port scan\", \"help subdomains\"")
        print("Type \"scope\" or \"list authorized targets\" to see your saved websites.")
        print("Use \"scope remove <target>\" to revoke one website without affecting the others.")
        print("Or open the Tools panel and tap the \"?\" next to any tool "
              "to see exactly how it works.")
        return

    if _matches_any(normalized, _AUDIT_PATTERNS):
        target = input_fn("Target domain? > ").strip()
        depth_raw = input_fn("Depth? [1] Quick [2] Standard [3] Deep > ").strip().lower()
        depth = _DEPTH_LABELS.get(depth_raw)
        if not target:
            print("\nNo target given - cancelled.")
            return
        if not depth:
            print(f"\nDidn't recognize '{depth_raw}' as a depth - pick 1, 2, or 3. Cancelled.")
            return
        run_audit(target, depth, confirm_callback, confirm_install_callback)
        return

    if _matches_any(normalized, _HISTORY_ALL_PATTERNS):
        print(history.format_history(history.general_history(), "Recent activity"))
        return

    m = _matches_any(normalized, _HISTORY_TOOL_PATTERNS)
    if m:
        tool = m.group("tool")
        print(history.format_history(history.tool_history(tool), f"History for {tool}"))
        return

    m = _matches_any(normalized, _HEALTH_SCORE_PATTERNS)
    if m:
        target = m.group("target")
        result = compute_for_target(target)
        print(format_health_score(result, target))
        return

    m = _matches_any(normalized, _SCOPE_ADD_PATTERNS)
    if m:
        target = m.group("target")
        guardian.add_to_scope(target)
        print(f"\nAdded '{target}' to your authorized scope.")
        return

    m = _matches_any(normalized, _SCOPE_REMOVE_PATTERNS)
    if m:
        target = m.group("target")
        guardian.remove_from_scope(target)
        print(
            f"\nRemoved '{target}' from your authorized scope. "
            "Tools will be blocked from using it until you authorize it again."
        )
        return

    if _matches_any(normalized, _SCOPE_LIST_PATTERNS):
        targets = guardian.load_scope()
        if not targets:
            print("\nNo authorized targets yet. Try: \"authorize example.com\"")
        else:
            print("\nYou're authorized to test:")
            for t in targets:
                print(f"  - {t}")
        return

    m = _matches_any(normalized, _EXPLAIN_PATTERNS)
    if m:
        tool = _resolve_topic(m.group("topic"))
        if tool:
            print(format_help(tool))
        else:
            print(
                "\nI don't have a plain-English explanation for that one yet. "
                "Try: \"explain port scan\", \"explain sql injection\", "
                "\"explain tls\", \"explain secret scan\"."
            )
        return

    # Normal English command
    intent = parse(raw_input)

    if intent is None:
        print(format_unrecognized_help(list_supported_phrases(), raw_input))
        return

    if not registry.is_registered(intent.tool):
        print(f"\n'{intent.description}' is recognized, but not wired up to a tool yet.")
        return

    tier_error = registry.tier_access_error(intent.tool)
    if tier_error:
        print(f"\n{tier_error}")
        return

    allowed = guardian.gate(intent, confirm_callback=confirm_callback)
    if not allowed:
        history.record(intent.tool, intent.target or "n/a", raw_input, "blocked")
        return

    # Auto-install the underlying tool if it's missing, asking first.
    binary = registry.binary_for(intent.tool)
    if binary and not installer.offer_install(binary, confirm_callback=confirm_install_callback):
        history.record(intent.tool, intent.target or "n/a", raw_input, "error",
                        f"{binary} not available")
        return

    print(f"\nRunning: {intent.description} ...")
    result = registry.run(intent.tool, intent.target, options=intent.extra) if intent.extra else registry.run(intent.tool, intent.target)
    print(format_result(result))

    outcome = "completed" if result.ok else "error"
    summary = f"{len(result.findings)} finding(s)" if result.ok else result.error
    history.record(intent.tool, intent.target or "n/a", raw_input, outcome, summary)
    if result_callback is not None:
        try:
            result_callback(intent, result)
        except Exception:
            # A presentation failure must never turn a completed scan into
            # a failed scan or hide the tool's actual result.
            print("\nOPOSITE couldn't prepare next-step recommendations for this result.")


def main():
    print("OPOSITE - plain-English security testing")
    print("Type 'help' for what you can ask, or 'scope add <target>' to get started.\n")

    if len(sys.argv) > 1:
        # allow: oposite "scan example.com for open ports"
        handle_input(" ".join(sys.argv[1:]))
        return

    while True:
        try:
            raw = input("oposite> ")
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye.")
            break

        if raw.strip().lower() in ("exit", "quit"):
            print("Goodbye.")
            break

        if raw.strip():
            handle_input(raw)


if __name__ == "__main__":
    main()
