import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gui import workspace


class WorkspaceTests(unittest.TestCase):
    def test_prepare_creates_managed_directories(self):
        with tempfile.TemporaryDirectory() as temp:
            root = workspace.prepare_workspace(Path(temp) / "My OPOSITE")
            self.assertTrue((root / "Tools").is_dir())
            self.assertTrue((root / "Tools" / "packages" / "python").is_dir())
            self.assertTrue((root / "Projects").is_dir())
            self.assertTrue((root / "Logs").is_dir())

    def test_existing_files_are_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            existing = root / "Projects" / "keep.txt"
            existing.parent.mkdir()
            existing.write_text("keep", encoding="utf-8")
            workspace.prepare_workspace(root)
            self.assertEqual(existing.read_text(encoding="utf-8"), "keep")

    def test_rejects_windows_invalid_names(self):
        for name in ("", ".", "..", "bad/name", "bad:name", "trailing."):
            with self.subTest(name=name), self.assertRaises(ValueError):
                workspace.validate_folder_name(name)

    def test_save_and_load_workspace(self):
        with tempfile.TemporaryDirectory() as temp:
            config = Path(temp) / "workspace.json"
            with mock.patch.object(workspace, "config_path", return_value=config):
                saved = workspace.save_workspace(Path(temp) / "Workspace")
                self.assertEqual(workspace.load_workspace(), saved)
                self.assertEqual(json.loads(config.read_text())["workspace"], str(saved))

    def test_missing_workspace_pointer_returns_none(self):
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(workspace, "config_path", return_value=Path(temp) / "missing.json"):
                self.assertIsNone(workspace.load_workspace())


if __name__ == "__main__":
    unittest.main()
