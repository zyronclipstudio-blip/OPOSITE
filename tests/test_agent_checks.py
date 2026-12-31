"""Tests for the local, API-free agent diagnostics."""

import tempfile
import unittest
from pathlib import Path

from engine.agent_checks import create_local_agent_center


class LocalAgentDiagnosticTests(unittest.TestCase):
    def test_all_six_local_diagnostic_agents_return_structured_results(self):
        with tempfile.TemporaryDirectory() as directory:
            center = create_local_agent_center(Path(directory) / "agents.sqlite3")
            try:
                jobs = (
                    ("runtime", "runtime_audit"),
                    ("build", "build_check"),
                    ("mcp", "mcp_check"),
                    ("desktop", "desktop_check"),
                    ("security", "security_audit"),
                )
                ids = [center.submit(agent, task_type, {}) for agent, task_type in jobs]
                records = [center.wait(task_id, timeout=10) for task_id in ids]
                self.assertTrue(all(record.status == "succeeded" for record in records))
                self.assertTrue(all(isinstance(record.result, dict) for record in records))
                self.assertIn("registered_tools", records[0].result)
                self.assertIn("docker_available", records[1].result)
                self.assertIn("mcp_package_available", records[2].result)
                self.assertIn("tkinter_available", records[3].result)
                self.assertIn("checks", records[4].result)
                review_id = center.submit(
                    "verification", "evidence_review", {"task_ids": ids}
                )
                review = center.wait(review_id, timeout=5)
                self.assertEqual(review.status, "succeeded")
                self.assertTrue(review.result["all_complete"])
            finally:
                center.shutdown()


if __name__ == "__main__":
    unittest.main()
