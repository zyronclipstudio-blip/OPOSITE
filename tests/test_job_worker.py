"""Tests for durable worker validation and result handling."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from backend import job_worker


class JobWorkerTests(unittest.TestCase):
    def setUp(self):
        self.job = {
            "job_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "session_id": "12345678-1234-1234-1234-123456789012",
            "request_text": "check example.org",
            "permission_confirmed": False,
            "tool": "nmap",
            "target": "example.org",
        }
        self.intent = SimpleNamespace(
            tool="nmap", target="example.org", risk="passive"
        )

    def _validation_patches(self):
        return [
            patch.object(job_worker.api, "_session_exists", return_value=True),
            patch.object(job_worker.api, "parse", return_value=self.intent),
            patch.object(job_worker.registry, "is_registered", return_value=True),
            patch.object(job_worker.api, "_target_scope", side_effect=lambda x: x),
            patch.object(job_worker.api, "is_non_public_ip_target", return_value=False),
            patch.object(job_worker, "is_protected_target", return_value=False),
            patch.object(job_worker.api, "_has_embedded_credentials", return_value=False),
            patch.object(job_worker.registry, "binary_for", return_value=None),
        ]

    def test_expired_lease_recovery_returns_count_without_retrying(self):
        store = object.__new__(job_worker.JobStore)
        store.rpc = Mock(return_value=2)
        self.assertEqual(store.recover_expired(), 2)
        store.rpc.assert_called_once_with("recover_expired_oposite_jobs", {})

    def test_expired_lease_recovery_rejects_invalid_database_response(self):
        store = object.__new__(job_worker.JobStore)
        store.rpc = Mock(return_value=True)
        with self.assertRaises(RuntimeError):
            store.recover_expired()

    def test_validation_rechecks_session_and_target(self):
        patches = self._validation_patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7]:
            intent = job_worker._validate_job(self.job)
        self.assertEqual(intent.tool, "nmap")
        self.assertEqual(intent.target, "example.org")

    def test_active_job_requires_permission_confirmation(self):
        self.intent.risk = "active"
        patches = self._validation_patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
             patch.object(job_worker.api, "_is_authorized", return_value=True):
            with self.assertRaises(PermissionError):
                job_worker._validate_job(self.job)

    def test_active_job_rechecks_target_authorization(self):
        self.intent.risk = "active"
        self.job["permission_confirmed"] = True
        patches = self._validation_patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
             patch.object(job_worker.api, "_is_authorized", return_value=False):
            with self.assertRaises(PermissionError):
                job_worker._validate_job(self.job)

    def test_worker_checks_cancellation_before_starting_tool(self):
        store = Mock()
        store.heartbeat.return_value = False
        store.finish.return_value = True
        patches = self._validation_patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
             patch.object(job_worker.registry, "run") as run:
            job_worker.execute_job(store, self.job)

        run.assert_not_called()
        store.finish.assert_called_once()
        self.assertIn("cancelled or its worker lease was lost", store.finish.call_args.args[2])

    def test_worker_commits_tool_result(self):
        store = Mock()
        store.finish.return_value = True
        tool_result = SimpleNamespace(
            ok=True, findings=[{"name": "sample finding"}], error=""
        )
        patches = self._validation_patches()
        with patches[0], patches[1], patches[2], patches[3], patches[4], patches[5], patches[6], patches[7], \
             patch.object(job_worker.registry, "run", return_value=tool_result), \
             patch.object(job_worker, "format_result", return_value="Scan complete"):
            job_worker.execute_job(store, self.job)

        store.finish.assert_called_once()
        args = store.finish.call_args.args
        self.assertEqual(args[0], self.job["job_id"])
        self.assertIsNone(args[2])
        self.assertTrue(args[1]["ok"])
        self.assertEqual(args[1]["formatted"], "Scan complete")


if __name__ == "__main__":
    unittest.main()
