"""Adapter for PhoneInfoga - phone number OSINT.

Phone-number OSINT is paused until OPOSITE implements a separate
number-ownership or explicit-consent check. DNS verification cannot
prove that a phone number belongs to the requesting user.
"""

from .base import ToolResult


def scan(target: str) -> ToolResult:
    return ToolResult(
        tool="phoneinfoga",
        target=target,
        ok=False,
        raw_output="",
        error=(
            "PhoneInfoga is paused. OPOSITE does not yet verify that the "
            "number belongs to you or that its owner consented to the lookup."
        ),
    )
