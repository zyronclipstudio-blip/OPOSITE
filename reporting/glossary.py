"""
Plain-English gloss for jargon words that show up INSIDE raw tool
output - not what a tool does (that's parser/explanations.py), but
what a specific word in its result actually means.

"21/tcp filtered ftp" is technically correct output, but "filtered"
means nothing to someone who isn't already a security person - and
OPOSITE's whole premise is that you shouldn't have to already know
that. Rather than hand-write this per tool, this scans whatever raw
findings a result produced for any word it recognizes, and prints a
short one-line meaning for each one actually seen - once per term,
not once per line, so a 20-line port scan doesn't repeat itself 20
times.
"""

import re

# word -> one-line plain-English meaning. Matched as a whole word,
# case-insensitively, against each finding line.
_TERMS = {
    "open": "a real door that answered - something is actually listening there.",
    "closed": "the door exists but nothing is listening behind it right now.",
    "filtered": "no answer came back at all - usually a firewall silently "
                "dropping the knock, not a real yes/no. Can't confirm "
                "open or closed from here.",
    "unfiltered": "something answered, but wouldn't say if it's actually open.",
    "critical": "the most serious severity - fix this first.",
    "high": "a serious finding - worth fixing soon.",
    "medium": "worth looking into, lower urgency than high/critical.",
    "low": "minor - good to know about, rarely urgent on its own.",
    "info": "background detail, not a vulnerability by itself.",
}

# Build once: a regex that matches any of the above as a whole word.
_TERM_RE = re.compile(
    r"\b(" + "|".join(re.escape(t) for t in _TERMS) + r")\b", re.IGNORECASE
)


def gloss_for_findings(findings: list) -> list:
    """Given a list of raw finding lines/dicts, return plain-English
    glosses for every jargon term actually seen - in first-seen order,
    each one only once."""
    seen = []
    for f in findings:
        text = f if isinstance(f, str) else str(f)
        for match in _TERM_RE.finditer(text):
            term = match.group(1).lower()
            if term not in seen:
                seen.append(term)
    return [f"  - \"{term}\" means: {_TERMS[term]}" for term in seen]
