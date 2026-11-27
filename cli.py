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

import sys

from parser.dictionary import parse, list_supported_phrases
from parser.explanations import format_unrecognized_help, format_help, get_explanation
from guardian import guardian
from engine import registry, installer
from reporting.formatter import format_result
from reporting import history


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

_HISTORY_ALL_PATTERNS = [
    r"^history$", r"^show (my )?history$", r"^what have i (done|run)( so far)?$",
]

_HISTORY_TOOL_PATTERNS = [
    r"^history (for )?(?P<tool>\S+)$",
    r"^show (my )?history for (?P<tool>\S+)$",
    r"^what have i run with (?P<tool>\S+)$",
]

_SCOPE_ADD_PATTERNS = [
    r"^scope add (?P<target>\S+)$",
    r"^add (?P<target>\S+) to (my )?scope$",
    r"^authorize (?P<target>\S+)$",
    r"^i(\'m| am)? authorized( to test)? (?P<target>\S+)$",
]

_SCOPE_LIST_PATTERNS = [
    r"^scope$", r"^(show|what('s| is)) (my )?scope$",
    r"^what('s| is) (in )?my authorized scope$",
    r"^what am i authorized (for|to test)$",
]


def _matches_any(text: str, patterns: list[str]) -> re.Match | None:
    for p in patterns:
        m = re.match(p, text)
        if m:
            return m
    return None


def handle_input(raw_input: str):
    raw_input = raw_input.strip()
    normalized = raw_input.lower().rstrip(".")

    # Special commands - accept several natural phrasings, not one rigid syntax
    if _matches_any(normalized, _HELP_PATTERNS):
        print(format_unrecognized_help(list_supported_phrases()))
        return

    if _matches_any(normalized, _HISTORY_ALL_PATTERNS):
        print(history.format_history(history.general_history(), "Recent activity"))
        return

    m = _matches_any(normalized, _HISTORY_TOOL_PATTERNS)
    if m:
        tool = m.group("tool")
        print(history.format_history(history.tool_history(tool), f"History for {tool}"))
        return

    m = _matches_any(normalized, _SCOPE_ADD_PATTERNS)
    if m:
        target = m.group("target")
        guardian.add_to_scope(target)
        print(f"\nAdded '{target}' to your authorized scope.")
        return

    if _matches_any(normalized, _SCOPE_LIST_PATTERNS):
        targets = guardian.load_scope()
        if not targets:
            print("\nNo authorized targets yet. Try: \"authorize example.com\"")
        else:
            print("\nYou're authorized to test:")
            for t in targets:
                print(f"  • {t}")
        return

    # Normal English command
    intent = parse(raw_input)

    if intent is None:
        print(format_unrecognized_help(list_supported_phrases()))
        return

    if not registry.is_registered(intent.tool):
        print(f"\n'{intent.description}' is recognized, but not wired up to a tool yet.")
        return

    allowed = guardian.gate(intent, confirm_callback=_confirm)
    if not allowed:
        history.record(intent.tool, intent.target or "n/a", raw_input, "blocked")
        return

    # Auto-install the underlying tool if it's missing, asking first.
    binary = registry.binary_for(intent.tool)
    if binary and not installer.offer_install(binary, confirm_callback=_confirm_install):
        history.record(intent.tool, intent.target or "n/a", raw_input, "error",
                        f"{binary} not available")
        return

    print(f"\nRunning: {intent.description} ...")
    result = registry.run(intent.tool, intent.target)
    print(format_result(result))

    outcome = "completed" if result.ok else "error"
    summary = f"{len(result.findings)} finding(s)" if result.ok else result.error
    history.record(intent.tool, intent.target or "n/a", raw_input, outcome, summary)


def main():
    print("OPOSITE — plain-English security testing")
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
