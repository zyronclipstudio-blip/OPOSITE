"""Ensure command history never persists common credentials in clear text."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from reporting import history


class HistoryRedactionTests(unittest.TestCase):
    def test_corrupt_history_is_preserved_and_replaced_with_empty_history(self):
        with tempfile.TemporaryDirectory() as directory:
            history_path = Path(directory) / "history.json"
            history_path.write_text("{broken json", encoding="utf-8")
            with patch.object(history, "HISTORY_FILE", history_path):
                self.assertEqual(history._load(), [])
                backups = list(Path(directory).glob("history.corrupt-*.json"))
                self.assertEqual(len(backups), 1)
                self.assertEqual(backups[0].read_text(encoding="utf-8"), "{broken json")
                self.assertEqual(json.loads(history_path.read_text(encoding="utf-8")), [])

    def test_record_redacts_url_passwords_and_secret_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            history_path = Path(directory) / "history.json"
            with patch.object(history, "HISTORY_FILE", history_path):
                history.record(
                    "demo", "https://alice:supersecret@example.test",
                    "scan with api_key=abc123 password=hunter2", "completed",
                    summary='token=private-token and {"access_token": "history-json-token", "password": "history secret with spaces"}',
                )
                stored = json.loads(history_path.read_text(encoding="utf-8"))[0]

        serialized = json.dumps(stored)
        for secret in ("supersecret", "abc123", "hunter2", "private-token",
                       "history-json-token", "history secret with spaces"):
            self.assertNotIn(secret, serialized)
        self.assertIn("[REDACTED]", serialized)


if __name__ == "__main__":
    unittest.main()
