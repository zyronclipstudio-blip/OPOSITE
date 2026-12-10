"""
OPOSITE web backend - first version.

This is what the website talks to so scans actually run server-side
instead of needing a Windows install. It reuses the exact same
parser/guardian/registry/installer/reporting code the desktop app
already uses - same plain-English understanding, same tool logic,
same explanations. Only the "how a person confirms things" part is
different, because an HTTP request can't block and wait for a
terminal y/N prompt the way the CLI does.

So every request is one of two kinds:
  - POST /api/parse   - "here's what you typed, what would you do?"
                         (no side effects, nothing runs yet)
  - POST /api/run     - "the person saw the preview and said go" -
                         this is the one that actually executes a tool

IMPORTANT - deliberately NOT done yet, and the site must not claim
otherwise until it's true:
  - No per-user accounts or per-user scope. Guardian's scope file
    (~/.oposite/scope.json) is a single shared file on this one
    server - fine for one person testing privately, NOT safe to open
    to the public yet, since any visitor would share (and could
    pollute) the same authorized-target list. /api/run requires an
    explicit "authorized" flag on every single request instead, so
    there's no persistent shared state to get this wrong.
  - No abuse/rate limiting beyond each tool's own built-in timeout.
  - No auth. Anyone who can reach this URL can ask it to run a tool.
This is a working local/dev milestone, not something to point the
public website at yet.
"""

from __future__ import annotations

import traceback

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from parser.dictionary import parse
from engine import registry, installer
from reporting.formatter import format_result

app = FastAPI(title="OPOSITE backend")

# Wide open for now since this isn't pointed at by the public site
# yet - will be narrowed to the real site origin before it is.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class RequestIn(BaseModel):
    text: str


class RunIn(BaseModel):
    text: str
    authorized: bool = False


def _auto_confirm_install(prompt_text: str) -> bool:
    """
    There's no human at a terminal on a server - if a tool genuinely
    needs installing to answer a request, that's a one-time setup
    cost this server should just absorb, not something to ask a web
    visitor to approve.
    """
    return True


@app.get("/api/health")
def health():
    return {"ok": True}


@app.post("/api/parse")
def api_parse(body: RequestIn):
    """Preview only - parses the request and says what it WOULD do.
    Nothing runs, nothing is installed, no side effects at all."""
    intent = parse(body.text)

    if intent is None:
        return {
            "ok": False,
            "recognized": False,
            "message": "I didn't recognize that as something I can do yet. "
                       "Try phrasing it like \"check example.com for open ports\".",
        }

    if not registry.is_registered(intent.tool):
        return {
            "ok": False,
            "recognized": True,
            "message": f"\"{intent.description}\" is recognized, but isn't wired up to a tool yet.",
        }

    return {
        "ok": True,
        "recognized": True,
        "tool": intent.tool,
        "target": intent.target,
        "description": intent.description,
        "risk": intent.risk,
        "needs_authorization": intent.risk in ("active", "intrusive"),
    }


@app.post("/api/run")
def api_run(body: RunIn):
    """Actually runs the tool - only after the person has seen the
    preview from /api/parse and explicitly confirmed."""
    intent = parse(body.text)

    if intent is None or not registry.is_registered(intent.tool):
        return {"ok": False, "message": "Nothing to run - re-check with /api/parse first."}

    if intent.risk in ("active", "intrusive") and not body.authorized:
        return {
            "ok": False,
            "message": "This is an active check against a real target. Confirm you own "
                       "it or have explicit permission to test it before this can run.",
        }

    binary = registry.binary_for(intent.tool)
    if binary:
        try:
            installed = installer.offer_install(binary, confirm_callback=_auto_confirm_install)
        except Exception as e:
            return {"ok": False, "message": f"Install step failed: {e}"}
        if not installed:
            return {"ok": False, "message": f"'{binary}' isn't available on this server right now."}

    try:
        result = registry.run(intent.tool, intent.target)
    except Exception as e:
        return {"ok": False, "message": f"The tool crashed: {e}\n{traceback.format_exc(limit=2)}"}

    return {
        "ok": result.ok,
        "tool": intent.tool,
        "target": intent.target,
        "findings": result.findings,
        "error": result.error,
        "formatted": format_result(result),
    }
