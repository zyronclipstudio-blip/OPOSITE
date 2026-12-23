"""Durable OPOSITE job worker.

Run as a separate trusted Railway worker service with the same repository
image and SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY environment variables.
Never expose this process or its service-role key to browsers.
"""

from __future__ import annotations

import json
import logging
import os
import socket
import threading
import time
import uuid
from typing import Any

import httpx

from backend import main as api
from engine import registry
from reporting.formatter import format_result
from guardian.protected_assets import is_protected_target

LOG = logging.getLogger("oposite.job_worker")
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_KEY = os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
WORKER_ID = os.environ.get("OPOSITE_JOB_WORKER_ID") or f"{socket.gethostname()}-{uuid.uuid4()}"
POLL_SECONDS = max(1, min(int(os.environ.get("OPOSITE_JOB_POLL_SECONDS", "3")), 30))
LEASE_SECONDS = 420
HEARTBEAT_SECONDS = 25
_STOP = threading.Event()


class JobStore:
    def __init__(self, client: httpx.Client | None = None):
        if not SUPABASE_URL or not SUPABASE_KEY:
            raise RuntimeError("SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required")
        self.client = client or httpx.Client(
            base_url=f"{SUPABASE_URL}/rest/v1/",
            headers={
                "apikey": SUPABASE_KEY,
                "Authorization": f"Bearer {SUPABASE_KEY}",
                "Content-Type": "application/json",
            },
            timeout=20,
        )

    def rpc(self, name: str, payload: dict[str, Any]):
        response = self.client.post(f"rpc/{name}", json=payload)
        response.raise_for_status()
        return response.json()

    def recover_expired(self) -> int:
        result = self.rpc("recover_expired_oposite_jobs", {})
        if isinstance(result, bool) or not isinstance(result, int):
            raise RuntimeError("Supabase returned an invalid recovery count")
        return result

    def claim(self):
        rows = self.rpc("claim_oposite_job", {
            "p_worker_id": WORKER_ID,
            "p_lease_seconds": LEASE_SECONDS,
        })
        if isinstance(rows, dict):
            return rows
        return rows[0] if isinstance(rows, list) and rows else None

    def heartbeat(self, job_id: str) -> bool:
        result = self.rpc("heartbeat_oposite_job", {
            "p_job_id": job_id,
            "p_worker_id": WORKER_ID,
            "p_lease_seconds": LEASE_SECONDS,
        })
        return result is True

    def finish(self, job_id: str, result: dict[str, Any], error: str | None):
        return self.rpc("finish_oposite_job", {
            "p_job_id": job_id,
            "p_worker_id": WORKER_ID,
            "p_result": result,
            "p_error_message": error,
        })


def _json_safe(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


def _heartbeat_loop(store: JobStore, job_id: str, cancel_requested: threading.Event,
                    finished: threading.Event):
    while not finished.wait(HEARTBEAT_SECONDS):
        try:
            if not store.heartbeat(job_id):
                cancel_requested.set()
                return
        except Exception:
            # Do not assume the lease is still valid after a database outage.
            # The worker will not claim another job while this job is executing.
            LOG.exception("Heartbeat failed for job %s", job_id)
            cancel_requested.set()
            return


def _validate_job(job: dict[str, Any]):
    """Re-validate permissions and scope at execution time, not only enqueue time."""
    job_id = str(job.get("job_id") or "")
    session_id = str(job.get("session_id") or "")
    request_text = job.get("request_text")
    stored_tool = job.get("tool")
    stored_target = job.get("target") or ""

    if not api._is_valid_session(session_id) or not api._session_exists(session_id):
        raise ValueError("The browser session is no longer valid.")
    if not isinstance(request_text, str) or not request_text.strip():
        raise ValueError("The stored request is empty.")
    intent = api.parse(request_text)
    if intent is None or not registry.is_registered(intent.tool):
        raise ValueError("The request could not be safely parsed when the worker picked it up.")
    if intent.tool != stored_tool:
        raise ValueError("The selected tool changed between queueing and execution.")
    if intent.tool in api.PAUSED_TOOLS:
        raise ValueError("This tool is currently paused.")
    if not intent.target or api._target_scope(intent.target) != stored_target:
        raise ValueError("The target changed between queueing and execution.")
    if api.is_non_public_ip_target(intent.target):
        raise ValueError(api.non_public_target_message())
    if is_protected_target(intent.target):
        raise ValueError(api.protected_target_message())
    if api._has_embedded_credentials(intent.target):
        raise ValueError("Targets containing embedded credentials are not accepted.")

    if intent.risk in ("active", "intrusive"):
        if job.get("permission_confirmed") is not True:
            raise PermissionError("Explicit permission confirmation is missing.")
        if not api._is_authorized(session_id, intent.target):
            raise PermissionError("The target no longer has a valid authorization record.")

    binary = registry.binary_for(intent.tool)
    if binary in api.LOCAL_ONLY_BINARIES and api._is_hosted_runtime():
        raise ValueError("This tool requires local machine resources and cannot run on hosted workers.")
    return intent


def execute_job(store: JobStore, job: dict[str, Any]):
    job_id = str(job["job_id"])
    cancel_requested = threading.Event()
    heartbeat_finished = threading.Event()
    heartbeat = threading.Thread(
        target=_heartbeat_loop,
        args=(store, job_id, cancel_requested, heartbeat_finished),
        name=f"heartbeat-{job_id[:8]}",
        daemon=True,
    )
    heartbeat.start()
    error = None
    payload: dict[str, Any] = {}

    try:
        intent = _validate_job(job)
        # Check the database immediately before execution. The background
        # heartbeat loop sleeps between renewals, so relying on its first tick
        # here would leave a cancellation race immediately after claim.
        if not store.heartbeat(job_id):
            raise InterruptedError("The job was cancelled or its worker lease was lost before execution began.")
        if cancel_requested.is_set():
            raise InterruptedError("The job was cancelled before execution began.")
        result = registry.run(intent.tool, intent.target)
        payload = {
            "ok": bool(result.ok),
            "tool": intent.tool,
            "target": intent.target,
            "findings": _json_safe(result.findings),
            "formatted": format_result(result),
        }
        if not result.ok:
            error = result.error or "The tool reported a failure."
    except InterruptedError as exc:
        error = str(exc)
    except Exception as exc:
        # Store a safe summary, not tracebacks or environment details.
        error = str(exc)[:500] or "The worker could not execute this job."
        LOG.warning("Job %s failed validation or execution: %s", job_id, type(exc).__name__)
    finally:
        heartbeat_finished.set()
        heartbeat.join(timeout=2)

    if cancel_requested.is_set() and error is None:
        error = "Cancellation was requested while the tool was running. The tool may have completed before it could stop."
    try:
        accepted = store.finish(job_id, payload, error)
        if accepted is not True:
            LOG.error("Worker no longer owns job %s; result was not committed", job_id)
    except Exception:
        LOG.exception("Could not commit result for job %s", job_id)


def run_forever():
    store = JobStore()
    LOG.info("OPOSITE job worker started: %s", WORKER_ID)
    while not _STOP.is_set():
        try:
            recovered = store.recover_expired()
            if recovered:
                LOG.warning("Marked %s expired job lease(s) as interrupted; no automatic retry", recovered)
            job = store.claim()
            if job:
                execute_job(store, job)
                continue
        except Exception:
            LOG.exception("Job polling failed")
        _STOP.wait(POLL_SECONDS)


if __name__ == "__main__":
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    try:
        run_forever()
    except KeyboardInterrupt:
        _STOP.set()
