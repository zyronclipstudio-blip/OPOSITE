"""Tests for verified, safe OPOSITE update packages."""
import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path

from gui.updater import safe_extract_update, verify_sha256


class UpdatePackageTests(unittest.TestCase):
    def test_accepts_matching_sha256(self):
        payload = b"OPOSITE update"
        verify_sha256(payload, hashlib.sha256(payload).hexdigest())

    def test_rejects_missing_or_wrong_digest(self):
        with self.assertRaises(ValueError):
            verify_sha256(b"payload", "")
        with self.assertRaises(ValueError):
            verify_sha256(b"payload", "0" * 64)

    def test_extracts_valid_app_archive(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "update.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("OPOSITE/OPOSITE.exe", "exe")
                archive.writestr("OPOSITE/_internal/runtime.dll", "dll")
            destination = Path(root) / "staging"
            with zipfile.ZipFile(archive_path) as archive:
                app_dir = safe_extract_update(archive, str(destination))
            self.assertEqual((Path(app_dir) / "OPOSITE.exe").read_text(), "exe")
            self.assertTrue((Path(app_dir) / "_internal/runtime.dll").exists())

    def test_rejects_path_traversal(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "unsafe.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("../outside.txt", "bad")
            with zipfile.ZipFile(archive_path) as archive:
                with self.assertRaises(ValueError):
                    safe_extract_update(archive, str(Path(root) / "staging"))

    def test_rejects_archive_without_expected_executable(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "wrong.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("other.exe", "not OPOSITE")
            with zipfile.ZipFile(archive_path) as archive:
                with self.assertRaises(ValueError):
                    safe_extract_update(archive, str(Path(root) / "staging"))


if __name__ == "__main__":
    unittest.main()
