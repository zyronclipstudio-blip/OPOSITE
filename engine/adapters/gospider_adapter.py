"""Adapter for GoSpider - fast web crawler.

A second, independent crawler alongside katana - different crawling
logic can turn up different links, forms, and JS files on the same
site, so running both is more thorough than either alone.
"""

import subprocess
import tempfile
from .base import ToolResult, check_binary, run


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("gospider"):
        return ToolResult(
            tool="gospider", target=target, ok=False, raw_output="",
            error=("gospider is not installed. Install with: go install -v "
                   "github.com/jaeles-project/gospider@latest"),
        )

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"depth", "sitemap", "user_agent"}:
        return ToolResult(tool="gospider", target=target, ok=False, raw_output="", error="Unsupported GoSpider options were supplied.")
    depth = options.get("depth", 2)
    sitemap = options.get("sitemap", False)
    user_agent = options.get("user_agent", "web")
    if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= 4:
        return ToolResult(tool="gospider", target=target, ok=False, raw_output="", error="GoSpider crawl depth must be between 1 and 4.")
    if not isinstance(sitemap, bool):
        return ToolResult(tool="gospider", target=target, ok=False, raw_output="", error="GoSpider sitemap discovery must be true or false.")
    if user_agent not in {"web", "mobi"}:
        return ToolResult(tool="gospider", target=target, ok=False, raw_output="", error="GoSpider user agent must be web or mobi.")

    timeout = 90 + max(0, depth - 2) * 30
    try:
        # GoSpider writes crawl output to disk. Give it a private temporary
        # directory so the read-only worker filesystem remains read-only.
        with tempfile.TemporaryDirectory(prefix="oposite_gospider_") as output_dir:
            command = [
                "gospider", "-s", base_url, "-d", str(depth), "-q",
                "-u", user_agent, "-o", output_dir,
            ]
            if sitemap:
                command.append("--sitemap")
            proc = run(command, timeout=timeout)
    except subprocess.TimeoutExpired:
        return ToolResult(
            tool="gospider", target=target, ok=False, raw_output="",
            error="The crawl exceeded its configured time limit and was stopped.",
        )
    except Exception as e:
        return ToolResult(tool="gospider", target=target, ok=False, raw_output="", error=str(e))

    findings = [line.strip() for line in proc.stdout.splitlines() if line.strip()][:200]
    if not findings:
        findings.append(f"No links found crawling {target}.")

    return ToolResult(
        tool="gospider",
        target=target,
        ok=proc.returncode == 0,
        raw_output=proc.stdout,
        findings=findings,
        error=(proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Exited with code {proc.returncode} and produced no output.") if proc.returncode != 0 else "",
    )
