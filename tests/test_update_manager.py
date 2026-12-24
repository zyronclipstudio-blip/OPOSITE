"""Tests for OPOSITE's self-update archive extraction."""

import tempfile
import unittest
import zipfile
from pathlib import Path

from gui.update_manager import safe_extract_update_zip, verify_sha256_digest


class SafeUpdateExtractionTests(unittest.TestCase):
    def test_accepts_matching_release_sha256(self):
        import hashlib
        payload = b"trusted release bytes"
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        verify_sha256_digest(payload, digest)

    def test_rejects_missing_malformed_and_mismatched_release_digest(self):
        for digest in ("", "md5:" + "0" * 32, "sha256:bad", "sha256:" + "0" * 64):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                verify_sha256_digest(b"release", digest)

    def test_extracts_valid_archive(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "update.zip"
            destination = Path(root) / "new"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("OPOSITE/OPOSITE.exe", "binary")
            with zipfile.ZipFile(archive_path) as archive:
                safe_extract_update_zip(archive, str(destination))
            self.assertEqual((destination / "OPOSITE" / "OPOSITE.exe").read_text(), "binary")

    def test_rejects_path_traversal(self):
        for name in ("../outside", "/outside", "C:/outside", r"..\\outside"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root:
                archive_path = Path(root) / "update.zip"
                with zipfile.ZipFile(archive_path, "w") as archive:
                    archive.writestr(name, "bad")
                with zipfile.ZipFile(archive_path) as archive:
                    with self.assertRaises(ValueError):
                        safe_extract_update_zip(archive, str(Path(root) / "new"))

    def test_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "update.zip"
            info = zipfile.ZipInfo("OPOSITE/link")
            info.create_system = 3
            info.external_attr = 0o120777 << 16
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr(info, "../outside")
            with zipfile.ZipFile(archive_path) as archive:
                with self.assertRaises(ValueError):
                    safe_extract_update_zip(archive, str(Path(root) / "new"))

    def test_rejects_oversized_archive(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "update.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("OPOSITE/file", "12345")
            with zipfile.ZipFile(archive_path) as archive:
                with self.assertRaises(ValueError):
                    safe_extract_update_zip(
                        archive, str(Path(root) / "new"), max_uncompressed_bytes=4
                    )


if __name__ == "__main__":
    unittest.main()
