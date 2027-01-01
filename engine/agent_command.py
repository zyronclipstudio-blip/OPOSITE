"""Local, API-free coordination for OPOSITE specialist workers.

Workers are trusted in-process Python handlers. They receive typed JSON payloads,
run concurrently under a small resource cap, and report durable task status to a
shared SQLite registry. This module does not execute arbitrary shell commands,
load remote code, or call an AI provider.
"""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import threading
import uuid
from typing import Any, Callable, Mapping


@dataclass(frozen=True)
class AgentDefinition:
    agent_id: str
    label: str
    task_types: tuple[str, ...]


AGENT_DEFINITIONS: tuple[AgentDefinition, ...] = (
    AgentDefinition("runtime", "Runtime agent", ("tool_test", "runtime_audit")),
    AgentDefinition("build", "Build agent", ("build_check", "installer_check")),
    AgentDefinition("mcp", "MCP agent", ("mcp_check",)),
    AgentDefinition("desktop", "Desktop agent", ("desktop_check",)),
    AgentDefinition("security", "Security agent", ("security_audit",)),
    AgentDefinition("verification", "Verification agent", ("evidence_review",)),
)
AGENTS_BY_ID = {agent.agent_id: agent for agent in AGENT_DEFINITIONS}

TaskHandler = Callable[[Mapping[str, Any]], Any]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class TaskRecord:
    task_id: str
    agent_id: str
    task_type: str
    status: str
    created_at: str
    started_at: str | None
    finished_at: str | None
    payload: Mapping[str, Any]
    result: Any = None
    error: str | None = None


class AgentCommandCenter:
    """Coordinate local specialist workers with durable, evidence-backed status.

    Register explicit Python handlers for each permitted agent/task pair. The
    controller never turns user text into executable commands. Keep credentials
    and other secrets out of task payloads because payloads are persisted locally.
    """

    def __init__(self, database_path: str | os.PathLike[str], max_workers: int = 3):
        if isinstance(max_workers, bool) or not isinstance(max_workers, int):
            raise TypeError("max_workers must be an integer")
        if not 1 <= max_workers <= 8:
            raise ValueError("max_workers must be between 1 and 8")

        self.database_path = str(database_path)
        if self.database_path != ":memory:":
            Path(self.database_path).expanduser().resolve().parent.mkdir(
                parents=True, exist_ok=True
            )
        self._lock = threading.RLock()
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="oposite-agent"
        )
        self._handlers: dict[tuple[str, str], TaskHandler] = {}
        self._futures: dict[str, Future] = {}
        self._closed = False
        self._initialize_database()

    @contextmanager
    def _connect(self):
        """Open one SQLite connection and always close it after the transaction.

        sqlite3.Connection.__exit__ commits or rolls back, but does not close
        the handle. Explicit closure is required on Windows before temporary
        database directories can be removed or the database can be replaced.
        """
        connection = sqlite3.connect(self.database_path, timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 15000")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize_database(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_tasks (
                    task_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    task_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    payload_json TEXT NOT NULL,
                    result_json TEXT,
                    error TEXT
                )
                """
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_agent_tasks_status "
                "ON agent_tasks(status, created_at)"
            )

    def register_handler(
        self, agent_id: str, task_type: str, handler: TaskHandler
    ) -> None:
        definition = AGENTS_BY_ID.get(agent_id)
        if definition is None:
            raise ValueError(f"Unknown agent: {agent_id}")
        if task_type not in definition.task_types:
            raise ValueError(
                f"{agent_id} is not permitted to handle task type {task_type}"
            )
        if not callable(handler):
            raise TypeError("handler must be callable")
        with self._lock:
            if self._closed:
                raise RuntimeError("The agent command center is shut down")
            self._handlers[(agent_id, task_type)] = handler

    def submit(
        self, agent_id: str, task_type: str, payload: Mapping[str, Any] | None = None
    ) -> str:
        definition = AGENTS_BY_ID.get(agent_id)
        if definition is None:
            raise ValueError(f"Unknown agent: {agent_id}")
        if task_type not in definition.task_types:
            raise ValueError(
                f"{agent_id} is not permitted to handle task type {task_type}"
            )
        if payload is None:
            payload = {}
        if not isinstance(payload, Mapping):
            raise TypeError("payload must be a mapping")
        # Round-trip now to reject unserializable objects before queuing work.
        payload_json = json.dumps(dict(payload), ensure_ascii=False)
        with self._lock:
            if self._closed:
                raise RuntimeError("The agent command center is shut down")
            handler = self._handlers.get((agent_id, task_type))
            if handler is None:
                raise ValueError(f"No handler registered for {agent_id}:{task_type}")
            task_id = uuid.uuid4().hex
            created_at = _utc_now()
            with self._connect() as db:
                db.execute(
                    """
                    INSERT INTO agent_tasks
                    (task_id, agent_id, task_type, status, created_at, payload_json)
                    VALUES (?, ?, ?, 'queued', ?, ?)
                    """,
                    (task_id, agent_id, task_type, created_at, payload_json),
                )
            future = self._executor.submit(
                self._execute, task_id, handler, dict(payload)
            )
            self._futures[task_id] = future
            return task_id

    def _execute(
        self, task_id: str, handler: TaskHandler, payload: Mapping[str, Any]
    ) -> Any:
        with self._connect() as db:
            db.execute(
                "UPDATE agent_tasks SET status='running', started_at=? WHERE task_id=?",
                (_utc_now(), task_id),
            )
        try:
            result = handler(payload)
            result_json = json.dumps(result, ensure_ascii=False)
        except Exception as exc:
            message = f"{type(exc).__name__}: {exc}"[:1000]
            with self._connect() as db:
                db.execute(
                    """
                    UPDATE agent_tasks
                    SET status='failed', finished_at=?, error=?
                    WHERE task_id=?
                    """,
                    (_utc_now(), message, task_id),
                )
            raise
        with self._connect() as db:
            db.execute(
                """
                UPDATE agent_tasks
                SET status='succeeded', finished_at=?, result_json=?, error=NULL
                WHERE task_id=?
                """,
                (_utc_now(), result_json, task_id),
            )
        return result

    @staticmethod
    def _record(row: sqlite3.Row) -> TaskRecord:
        return TaskRecord(
            task_id=row["task_id"],
            agent_id=row["agent_id"],
            task_type=row["task_type"],
            status=row["status"],
            created_at=row["created_at"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            payload=json.loads(row["payload_json"]),
            result=json.loads(row["result_json"]) if row["result_json"] is not None else None,
            error=row["error"],
        )

    def get_task(self, task_id: str) -> TaskRecord | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM agent_tasks WHERE task_id=?", (task_id,)
            ).fetchone()
        return self._record(row) if row else None

    def list_tasks(
        self, agent_id: str | None = None, limit: int = 100
    ) -> tuple[TaskRecord, ...]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        if agent_id is not None and agent_id not in AGENTS_BY_ID:
            raise ValueError(f"Unknown agent: {agent_id}")
        query = "SELECT * FROM agent_tasks"
        params: tuple[Any, ...] = ()
        if agent_id is not None:
            query += " WHERE agent_id=?"
            params = (agent_id,)
        query += " ORDER BY created_at DESC LIMIT ?"
        params += (limit,)
        with self._connect() as db:
            rows = db.execute(query, params).fetchall()
        return tuple(self._record(row) for row in rows)

    def agent_status(self) -> tuple[dict[str, Any], ...]:
        with self._connect() as db:
            rows = db.execute(
                """
                SELECT agent_id, status, COUNT(*) AS total
                FROM agent_tasks
                GROUP BY agent_id, status
                """
            ).fetchall()
        counts: dict[str, dict[str, int]] = {}
        for row in rows:
            counts.setdefault(row["agent_id"], {})[row["status"]] = row["total"]
        snapshots = []
        for definition in AGENT_DEFINITIONS:
            agent_counts = counts.get(definition.agent_id, {})
            snapshots.append({
                "agent_id": definition.agent_id,
                "label": definition.label,
                "task_types": definition.task_types,
                "queued": agent_counts.get("queued", 0),
                "running": agent_counts.get("running", 0),
                "succeeded": agent_counts.get("succeeded", 0),
                "failed": agent_counts.get("failed", 0),
            })
        return tuple(snapshots)

    def wait(self, task_id: str, timeout: float | None = None) -> TaskRecord | None:
        with self._lock:
            future = self._futures.get(task_id)
        if future is not None:
            future.result(timeout=timeout)
        return self.get_task(task_id)

    def cancel(self, task_id: str) -> bool:
        with self._lock:
            future = self._futures.get(task_id)
            if future is None or not future.cancel():
                return False
            with self._connect() as db:
                db.execute(
                    """
                    UPDATE agent_tasks
                    SET status='cancelled', finished_at=?
                    WHERE task_id=? AND status='queued'
                    """,
                    (_utc_now(), task_id),
                )
            return True

    def shutdown(self, wait: bool = True) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._executor.shutdown(wait=wait, cancel_futures=False)

    def __enter__(self) -> "AgentCommandCenter":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.shutdown()
