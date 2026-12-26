"""Tests for persisting and validating the local OPOSITE workspace folder."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from gui import theme


class WorkspacePreferencesTests(unittest.TestCase):
    def test_workspace_selection_is_persisted_and_canonicalized(self):
        with tempfile.TemporaryDirectory() as root:
            config_dir = Path(root) / "settings"
            config_file = config_dir / "settings.json"
            workspace = Path(root) / "My Projects" / "OPOSITE"
            workspace.mkdir(parents=True)
            with patch.object(theme, "_CONFIG_DIR", str(config_dir)), patch.object(
                theme, "_CONFIG_FILE", str(config_file)
            ):
                selected = theme.set_workspace_path(str(workspace))
                self.assertEqual(selected, os.path.realpath(workspace))
                self.assertEqual(theme.get_workspace_path(), os.path.realpath(workspace))
                saved = json.loads(config_file.read_text(encoding="utf-8"))
                self.assertEqual(saved["workspace_path"], os.path.realpath(workspace))

    def test_workspace_setting_rejects_missing_and_file_paths(self):
        with tempfile.TemporaryDirectory() as root:
            config_dir = Path(root) / "settings"
            config_file = config_dir / "settings.json"
            file_path = Path(root) / "not-a-folder.txt"
            file_path.write_text("x", encoding="utf-8")
            with patch.object(theme, "_CONFIG_DIR", str(config_dir)), patch.object(
                theme, "_CONFIG_FILE", str(config_file)
            ):
                with self.assertRaises(ValueError):
                    theme.set_workspace_path(str(Path(root) / "missing"))
                with self.assertRaises(ValueError):
                    theme.set_workspace_path(str(file_path))
                with self.assertRaises(ValueError):
                    theme.set_workspace_path("")

    def test_workspace_setting_is_cleared_when_folder_disappears(self):
        with tempfile.TemporaryDirectory() as root:
            config_dir = Path(root) / "settings"
            config_file = config_dir / "settings.json"
            workspace = Path(root) / "workspace"
            workspace.mkdir()
            with patch.object(theme, "_CONFIG_DIR", str(config_dir)), patch.object(
                theme, "_CONFIG_FILE", str(config_file)
            ):
                theme.set_workspace_path(str(workspace))
                workspace.rmdir()
                self.assertEqual(theme.get_workspace_path(), "")


if __name__ == "__main__":
    unittest.main()
