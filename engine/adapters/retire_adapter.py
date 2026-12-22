"""Browser-free Retire.js scan of static JavaScript loaded by a website.

Fetches the page's script tags and inline scripts, then uses the official
Retire.js CLI against a temporary directory. Dynamic scripts created by
JavaScript at runtime are not evaluated.
"""

import json
import os
import subprocess
import tempfile
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from guardian.protected_assets import is_non_public_ip_target, is_protected_target

from .base import ToolResult, check_binary, run

_MAX_HTML_BYTES = 2 * 1024 * 1024
_MAX_SCRIPT_BYTES = 2 * 1024 * 1024
_MAX_TOTAL_SCRIPT_BYTES = 8 * 1024 * 1024
_MAX_EXTERNAL_SCRIPTS = 25


class _ScriptCollector(HTMLParser):
    def __init__(self, page_url: str):
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.external_urls = []
        self.inline_scripts = []
        self._inside_inline_script = False
        self._inline_parts = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "script":
            return
        src = dict(attrs).get("src")
        if src:
            candidate = urljoin(self.page_url, src.strip())
            if urlsplit(candidate).scheme in {"http", "https"}:
                self.external_urls.append(candidate)
        else:
            self._inside_inline_script = True
            self._inline_parts = []

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self._inside_inline_script:
            content = "".join(self._inline_parts).strip()
            if content:
                self.inline_scripts.append(content)
            self._inside_inline_script = False
            self._inline_parts = []

    def handle_data(self, data):
        if self._inside_inline_script:
            self._inline_parts.append(data)


class _SafeRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if is_non_public_ip_target(newurl) or is_protected_target(newurl):
            raise URLError("Redirect to a private or protected host was blocked.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_text(url: str, max_bytes: int) -> tuple[str, str]:
    if is_non_public_ip_target(url) or is_protected_target(url):
        raise ValueError("Requests to private or protected hosts are blocked.")
    request = Request(
        url,
        headers={
            "User-Agent": "OPOSITE-RetireJS/1.0",
            "Accept": "text/html,application/javascript,text/javascript,*/*;q=0.5",
            "Accept-Encoding": "identity",
        },
    )
    opener = build_opener(_SafeRedirectHandler())
    with opener.open(request, timeout=15) as response:
        final_url = response.geturl()
        if is_non_public_ip_target(final_url) or is_protected_target(final_url):
            raise ValueError("Redirect to a private or protected host was blocked.")
        data = response.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"Response exceeded the {max_bytes // (1024 * 1024)} MB size limit.")
        return data.decode("utf-8", errors="replace"), final_url


def _format_json_findings(report: dict) -> list[str]:
    findings = []
    for entry in report.get("data", []):
        for component in entry.get("results", []):
            name = component.get("component", "unknown")
            version = component.get("version", "unknown")
            vulnerabilities = component.get("vulnerabilities") or []
            if vulnerabilities:
                details = ", ".join(
                    f"{item.get('identifiers', {}).get('CVE', ['known issue'])[0] if item.get('identifiers', {}).get('CVE') else 'known issue'}"
                    f" ({item.get('severity', 'unknown')})"
                    for item in vulnerabilities
                )
                findings.append(f"{name}@{version}: {details}")
            else:
                findings.append(f"{name}@{version}")
    return findings


def _format_sbom_findings(report: dict) -> list[str]:
    components = report.get("components", [])
    vulnerabilities = report.get("vulnerabilities", [])
    findings = [
        f"Component: {item.get('name', 'unknown')}@{item.get('version', 'unknown')}"
        for item in components
    ]
    findings.append(
        f"SBOM summary: {len(components)} component(s), "
        f"{len(vulnerabilities)} known vulnerability record(s)."
    )
    for item in vulnerabilities:
        ratings = item.get("ratings") or [{}]
        findings.append(
            f"Vulnerability: {item.get('id', 'unknown')} "
            f"({ratings[0].get('severity', 'unknown')})"
        )
    return findings


def scan(target: str, options: dict | None = None) -> ToolResult:
    if not check_binary("retire"):
        return ToolResult(
            tool="retire", target=target, ok=False, raw_output="",
            error="Retire.js is not installed. Install with: npm install -g retire",
        )

    options = {} if options is None else options
    if not isinstance(options, dict) or set(options) - {"sbom"}:
        return ToolResult(tool="retire", target=target, ok=False, raw_output="", error="Unsupported Retire.js options were supplied.")
    sbom = options.get("sbom", False)
    if not isinstance(sbom, bool):
        return ToolResult(tool="retire", target=target, ok=False, raw_output="", error="Retire.js SBOM option must be true or false.")

    base_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
    parsed = urlsplit(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ToolResult(tool="retire", target=target, ok=False, raw_output="", error="Provide a valid HTTP or HTTPS website URL.")

    fetch_errors = []
    script_count = 0
    try:
        page_html, final_page_url = _fetch_text(base_url, _MAX_HTML_BYTES)
    except Exception as exc:
        return ToolResult(tool="retire", target=target, ok=False, raw_output="", error=f"Could not fetch the target page: {exc}")

    collector = _ScriptCollector(final_page_url)
    collector.feed(page_html)
    script_urls = list(dict.fromkeys(collector.external_urls))[:_MAX_EXTERNAL_SCRIPTS]

    with tempfile.TemporaryDirectory(prefix="oposite_retire_") as scan_dir:
        total_bytes = 0
        for index, script_url in enumerate(script_urls):
            try:
                script, _ = _fetch_text(script_url, _MAX_SCRIPT_BYTES)
                encoded = script.encode("utf-8")
                if total_bytes + len(encoded) > _MAX_TOTAL_SCRIPT_BYTES:
                    fetch_errors.append("The total JavaScript download limit was reached.")
                    break
                with open(os.path.join(scan_dir, f"external_{index:03d}.js"), "w", encoding="utf-8") as handle:
                    handle.write(script)
                total_bytes += len(encoded)
                script_count += 1
            except Exception as exc:
                fetch_errors.append(f"{script_url}: {exc}")

        for index, script in enumerate(collector.inline_scripts[:10]):
            encoded = script.encode("utf-8")
            if total_bytes + len(encoded) > _MAX_TOTAL_SCRIPT_BYTES:
                fetch_errors.append("The total JavaScript download limit was reached.")
                break
            with open(os.path.join(scan_dir, f"inline_{index:03d}.js"), "w", encoding="utf-8") as handle:
                handle.write(script)
            total_bytes += len(encoded)
            script_count += 1

        if script_count == 0:
            findings = ["No static JavaScript script tags or inline scripts were found. Dynamic scripts are not evaluated."]
            if fetch_errors:
                findings.extend(f"Fetch incomplete: {item}" for item in fetch_errors)
            return ToolResult(tool="retire", target=target, ok=True, raw_output="", findings=findings, error="; ".join(fetch_errors))

        output_format = "cyclonedxJSON1_6" if sbom else "json"
        command = ["retire", "--path", scan_dir, "--outputformat", output_format]
        try:
            proc = run(command, timeout=60)
        except subprocess.TimeoutExpired:
            return ToolResult(tool="retire", target=target, ok=False, raw_output="", error="The JavaScript library scan took longer than 60 seconds and was stopped.")
        except Exception as exc:
            return ToolResult(tool="retire", target=target, ok=False, raw_output="", error=str(exc))

    report_output = (proc.stdout or proc.stderr) if sbom else proc.stdout
    try:
        report = json.loads(report_output)
        findings = _format_sbom_findings(report) if sbom else _format_json_findings(report)
    except (json.JSONDecodeError, AttributeError, TypeError):
        return ToolResult(tool="retire", target=target, ok=False, raw_output=report_output, error="Retire.js did not return valid JSON output.")

    if not findings:
        findings = ["No known-vulnerable JavaScript libraries found in the fetched scripts."]
    if fetch_errors:
        findings.extend(f"Fetch incomplete: {item}" for item in fetch_errors)

    ok = proc.returncode in (0, 13)
    error = "; ".join(fetch_errors)
    if not ok:
        error = proc.stderr.strip() or proc.stdout.strip()[-500:] or f"Retire.js exited with code {proc.returncode}."
    return ToolResult(
        tool="retire",
        target=target,
        ok=ok,
        raw_output=report_output,
        findings=findings,
        error=error,
    )
