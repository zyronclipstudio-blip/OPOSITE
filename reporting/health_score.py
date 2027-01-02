"""
A historical health summary calculated only from locally saved scan records.
OPOSITE no longer executes or records scanner runs. These values are retained
for viewing old history and must not be presented as a current live assessment.
"""

from dataclasses import dataclass

from reporting import history

# How much each severity costs, out of a starting 100. These are
# deliberately simple and explainable - no hidden weighting that
# can't be stated in one sentence.
_SEVERITY_PENALTY = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 1,
}

_DEFAULT_PENALTY = 5  # for a finding with no recognizable severity marker


@dataclass
class HealthScore:
    score: int
    grade: str
    total_findings: int
    scans_run: int
    note: str = ""


def _grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _penalty_for_finding(text: str) -> int:
    lowered = text.lower()
    for severity, penalty in _SEVERITY_PENALTY.items():
        if severity in lowered:
            return penalty
    return _DEFAULT_PENALTY


def compute_for_target(target: str) -> HealthScore:
    """
    Builds a score from every completed scan recorded in history for
    this target. Each finding deducts points from a starting 100,
    more for higher severity, capped so one noisy tool can't send the
    score to a nonsensical negative number.
    """
    # general_history() defaults to the last 20 - that's fine for "what
    # have I done" browsing, but a health score needs every scan run
    # against this target, not just the most recent handful.
    entries = [e for e in history.general_history(limit=10_000) if e.get("target") == target]
    completed = [e for e in entries if e.get("outcome") == "completed"]

    if not completed:
        return HealthScore(
            score=0, grade="N/A", total_findings=0, scans_run=0,
            note=(
                f"No historical OPOSITE scan records exist for {target}. "
                "OPOSITE does not execute scanners or collect new scan results."
            ),
        )

    score = 100
    total_findings = 0

    for entry in completed:
        summary = entry.get("summary", "") or ""
        # summary is stored as e.g. "7 finding(s)" - pull the count, and
        # treat each one as a generic-severity deduction since the raw
        # per-finding severity isn't kept in history, just the summary.
        count = 0
        for token in summary.replace("finding(s)", "").split():
            if token.isdigit():
                count = int(token)
                break
        total_findings += count
        score -= count * _DEFAULT_PENALTY

    score = max(0, min(100, score))

    return HealthScore(
        score=score,
        grade=_grade_for(score),
        total_findings=total_findings,
        scans_run=len(completed),
        note=(
            f"Historical view only: {len(completed)} completed scan record(s) "
            f"saved for {target}. OPOSITE does not collect new scan results."
        ),
    )


def format_health_score(result: HealthScore, target: str) -> str:
    lines = []
    lines.append("")
    lines.append("-" * 50)
    lines.append(f"  Health score for {target}: {result.score}/100 ({result.grade})")
    lines.append(f"  {result.note}")
    if result.scans_run:
        lines.append(f"  Total findings across those scans: {result.total_findings}")
        lines.append(
            "  This score reflects only the old records saved in OPOSITE. "
            "It is not a live assessment or a complete security audit."
        )
    lines.append("-" * 50)
    return "\n".join(lines)
