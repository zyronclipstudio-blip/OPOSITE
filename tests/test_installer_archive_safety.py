"""Regression tests for safe extraction of downloaded tool archives."""

import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from engine.installer import _safe_extract_zip


class InstallerArchiveSafetyTests(unittest.TestCase):
    def test_safe_archive_extracts_inside_destination(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "tool.zip"
            destination = Path(root) / "tools"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("bin/tool", "safe")
            with zipfile.ZipFile(archive_path) as archive:
                _safe_extract_zip(archive, str(destination))
            self.assertEqual((destination / "bin" / "tool").read_text(), "safe")

    def test_archive_rejects_traversal_and_absolute_paths(self):
        unsafe_names = ("../outside.txt", r"..\\outside.txt", r"..\outside.txt", "C:/outside.txt", "/outside.txt")
        for name in unsafe_names:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root:
                archive_path = Path(root) / "tool.zip"
                with zipfile.ZipFile(archive_path, "w") as archive:
                    archive.writestr(name, "unsafe")
                with zipfile.ZipFile(archive_path) as archive:
                    with self.assertRaises(ValueError):
                        _safe_extract_zip(archive, str(Path(root) / "tools"))

    def test_archive_rejects_symbolic_links(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "tool.zip"
            info = zipfile.ZipInfo("link")
            info.create_system = 3
            info.external_attr = (0o120777 << 16)
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr(info, "../outside.txt")
            with zipfile.ZipFile(archive_path) as archive:
                with self.assertRaises(ValueError):
                    _safe_extract_zip(archive, str(Path(root) / "tools"))


if __name__ == "__main__":
    unittest.main()
