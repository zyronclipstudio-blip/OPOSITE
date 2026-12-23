"""Tests for release download and update-package validation."""

import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path

from gui.update_utils import extract_release_app, verify_release_digest


class UpdatePackageTests(unittest.TestCase):
    def test_accepts_matching_release_digest(self):
        payload = b"verified release bytes"
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        verify_release_digest(payload, digest)

    def test_rejects_mismatched_release_digest(self):
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            verify_release_digest(b"wrong bytes", "sha256:" + ("0" * 64))

    def test_rejects_missing_or_malformed_digest(self):
        with self.assertRaisesRegex(ValueError, "valid SHA-256"):
            verify_release_digest(b"payload", "")

    def test_extracts_only_a_valid_oposite_release(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "release.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("OPOSITE/OPOSITE.exe", "executable placeholder")
                archive.writestr("OPOSITE/_internal/runtime.dll", "runtime placeholder")
            app_dir = Path(extract_release_app(str(archive_path), str(Path(root) / "staging")))
            self.assertEqual((app_dir / "OPOSITE.exe").read_text(), "executable placeholder")
            self.assertTrue((app_dir / "_internal" / "runtime.dll").is_file())

    def test_rejects_archive_without_oposite_executable(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "release.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("OPOSITE/readme.txt", "not an app")
            with self.assertRaisesRegex(ValueError, "OPOSITE.exe"):
                extract_release_app(str(archive_path), str(Path(root) / "staging"))

    def test_rejects_path_traversal_in_release_archive(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "release.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("../outside.txt", "unsafe")
            with self.assertRaises(ValueError):
                extract_release_app(str(archive_path), str(Path(root) / "staging"))
            self.assertFalse((Path(root) / "staging").exists())


if __name__ == "__main__":
    unittest.main()
