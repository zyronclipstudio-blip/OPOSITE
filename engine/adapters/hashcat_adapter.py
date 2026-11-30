"""Adapter for hashcat - offline password hash cracking.

Takes hashes that were already found (for example, from a secret scan,
a database dump the client gave testing access to, or a credential
audit tool) and checks how weak they are against a small built-in
wordlist. This never touches a live system or network - it works
entirely offline on hashes already in hand.
"""

import os
import subprocess
import tempfile

from .base import ToolResult, check_binary, run

_DEFAULT_WORDLIST = [
    "password", "123456", "123456789", "qwerty", "password1",
    "12345678", "111111", "12345", "1234567", "admin",
    "letmein", "welcome", "monkey", "login", "abc123",
    "starwars", "dragon", "passw0rd", "master", "hello",
]

# hashcat mode numbers for a few common, easy-to-identify hash shapes.
_MODE_BY_LENGTH = {
    32: "0",      # MD5
    40: "100",    # SHA1
    64: "1400",   # SHA256
}


def _guess_mode(hash_line: str) -> str:
    cleaned = hash_line.split(":")[-1].strip()
    return _MODE_BY_LENGTH.get(len(cleaned), "0")


def scan(target: str) -> ToolResult:
    """
    `target` here is a path to a local file containing one hash per
    line, not a domain - this tool cracks hashes you already have, it
    doesn't attack anything live.
    """
    if not check_binary("hashcat"):
        return ToolResult(
            tool="hashcat", target=target, ok=False, raw_output="",
            error="hashcat is not installed. Install with: apt install hashcat "
                  "(or see https://hashcat.net/hashcat/)",
        )

    if not os.path.isfile(target):
        return ToolResult(
            tool="hashcat", target=target, ok=False, raw_output="",
            error=f"'{target}' isn't a file I can read. Point this at a text file "
                  f"with one hash per line.",
        )

    with open(target, "r", errors="replace") as f:
        first_line = f.readline().strip()
    if not first_line:
        return ToolResult(
            tool="hashcat", target=target, ok=False, raw_output="",
            error="That hash file looks empty.",
        )

    mode = _guess_mode(first_line)
    wordlist_path = None
    out_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as wf:
            wf.write("\n".join(_DEFAULT_WORDLIST))
            wordlist_path = wf.name

        out_path = wordlist_path + ".out"

        try:
            run(
                ["hashcat", "-m", mode, "-a", "0", target, wordlist_path,
                 "--potfile-disable", "--outfile", out_path, "--quiet"],
                timeout=60,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(
                tool="hashcat", target=target, ok=False, raw_output="",
                error="Cracking took longer than 60 seconds against the built-in "
                      "wordlist and was stopped.",
            )

        cracked = []
        if os.path.exists(out_path):
            with open(out_path, "r", errors="replace") as f:
                cracked = [line.strip() for line in f if line.strip()]

        if cracked:
            findings = [f"Weak password found: {line}" for line in cracked]
        else:
            findings = [
                "No matches against the built-in common-password list. "
                "This does not mean the hash is strong - just that it "
                "wasn't one of the most common passwords."
            ]

        return ToolResult(
            tool="hashcat", target=target, ok=True,
            raw_output="\n".join(cracked), findings=findings,
        )
    except Exception as e:
        return ToolResult(tool="hashcat", target=target, ok=False, raw_output="", error=str(e))
    finally:
        for p in (wordlist_path, out_path):
            if p and os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
