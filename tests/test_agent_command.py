"""Tests for OPOSITE's local multi-agent command center."""

import tempfile
import threading
import unittest
from pathlib import Path

from engine.agent_command import AgentCommandCenter, AGENT_DEFINITIONS


class AgentCommandCenterTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "agents.sqlite3"
        self.center = AgentCommandCenter(self.db_path, max_workers=3)

    def tearDown(self):
        self.center.shutdown()
        self.temp_dir.cleanup()

    def test_all_specialist_agents_are_registered(self):
        self.assertEqual(
            {agent.agent_id for agent in AGENT_DEFINITIONS},
            {"runtime", "build", "mcp", "desktop", "security", "verification"},
        )

    def test_agent_can_only_receive_its_declared_task_types(self):
        with self.assertRaises(ValueError):
            self.center.register_handler("runtime", "build_check", lambda _payload: {})
        with self.assertRaises(ValueError):
            self.center.submit("unknown", "local_diagnostic", {})

    def test_tasks_run_and_persist_success_results(self):
        self.center.register_handler(
            "runtime", "local_diagnostic",
            lambda payload: {"tool": payload["tool"], "passed": True},
        )
        task_id = self.center.submit("runtime", "local_diagnostic", {"tool": "fixture_diagnostic"})
        task = self.center.wait(task_id, timeout=3)
        self.assertEqual(task.status, "succeeded")
        self.assertEqual(task.result, {"tool": "fixture_diagnostic", "passed": True})
        self.assertIsNotNone(task.started_at)
        self.assertIsNotNone(task.finished_at)
        self.assertEqual(self.center.get_task(task_id), task)

    def test_independent_workers_execute_concurrently(self):
        gate = threading.Barrier(3)
        self.center.register_handler("runtime", "local_diagnostic", lambda _p: gate.wait(timeout=3))
        self.center.register_handler("build", "build_check", lambda _p: gate.wait(timeout=3))
        self.center.register_handler("mcp", "mcp_check", lambda _p: gate.wait(timeout=3))
        ids = (
            self.center.submit("runtime", "local_diagnostic"),
            self.center.submit("build", "build_check"),
            self.center.submit("mcp", "mcp_check"),
        )
        records = [self.center.wait(task_id, timeout=5) for task_id in ids]
        self.assertTrue(all(record.status == "succeeded" for record in records))

    def test_handler_failure_is_reported_without_hiding_the_error(self):
        def fail(_payload):
            raise RuntimeError("fixture failure")

        self.center.register_handler("security", "security_audit", fail)
        task_id = self.center.submit("security", "security_audit")
        with self.assertRaisesRegex(RuntimeError, "fixture failure"):
            self.center.wait(task_id, timeout=3)
        record = self.center.get_task(task_id)
        self.assertEqual(record.status, "failed")
        self.assertIn("fixture failure", record.error)

    def test_status_summary_reports_each_agent(self):
        self.center.register_handler("desktop", "desktop_check", lambda _p: {"ok": True})
        task_id = self.center.submit("desktop", "desktop_check")
        self.center.wait(task_id, timeout=3)
        status = {item["agent_id"]: item for item in self.center.agent_status()}
        self.assertEqual(status["desktop"]["succeeded"], 1)
        self.assertEqual(status["runtime"]["succeeded"], 0)

    def test_payload_must_be_json_serializable_and_secrets_are_not_required(self):
        self.center.register_handler("runtime", "local_diagnostic", lambda _p: {"ok": True})
        with self.assertRaises(TypeError):
            self.center.submit("runtime", "local_diagnostic", {"invalid": object()})

    def test_worker_limit_is_bounded_for_desktop_machines(self):
        with self.assertRaises(ValueError):
            AgentCommandCenter(self.db_path, max_workers=99)


if __name__ == "__main__":
    unittest.main()
