"""Local, deterministic next-step recommendations for OPOSITE workflows.

Recommendations use a curated workflow map, then validate every proposed
English command with the canonical parser. Clicking one still routes through
the normal Guardian checks. No AI or external API is required.
"""

from dataclasses import dataclass

from engine import registry
from parser.dictionary import parse
from parser.explanations import get_explanation
from reporting.followups import suggestions_for


@dataclass(frozen=True)
class RecommendedAction:
    tool: str
    title: str
    reason: str
    command: str


def _same_target(expected: str, actual: str | None) -> bool:
    if not actual:
        return False
    return expected.strip().rstrip("/").casefold() == str(actual).strip().rstrip("/").casefold()


def recommend_next_steps(
    intent_key: str,
    target: str | None,
    result,
    limit: int = 3,
) -> tuple[RecommendedAction, ...]:
    """Return parse-verified next steps only for successful results with findings.

    The original target is carried into each generated command. Missing,
    paused, unlicensed, unregistered or unparseable tools are never suggested.
    """
    if not getattr(result, "ok", False):
        return ()
    findings = getattr(result, "findings", None)
    if not isinstance(findings, (list, tuple)) or not findings:
        return ()

    target_text = str(target or getattr(result, "target", "") or "").strip()
    if not target_text:
        return ()
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        return ()

    recommendations: list[RecommendedAction] = []
    seen: set[str] = set()
    for followup in suggestions_for(str(intent_key or "")):
        tool = followup.suggested_intent
        if tool in seen or tool == intent_key:
            continue
        if not registry.is_registered(tool) or registry.is_paused(tool):
            continue
        if registry.tier_access_error(tool):
            continue

        explanation = get_explanation(tool)
        if explanation is None or "example.com" not in explanation.example_phrase:
            continue

        command = explanation.example_phrase.replace("example.com", target_text, 1)
        parsed_intent = parse(command)
        if parsed_intent is None or parsed_intent.tool != tool:
            continue
        if not _same_target(target_text, parsed_intent.target):
            continue

        recommendations.append(
            RecommendedAction(
                tool=tool,
                title=explanation.name.replace(" - Pro", "").strip(),
                reason=followup.reason,
                command=command,
            )
        )
        seen.add(tool)
        if len(recommendations) >= min(limit, 3):
            break

    return tuple(recommendations)
