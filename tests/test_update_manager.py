"""Regression tests for OPOSITE's self-update download and install helpers."""

import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from gui.update_manager import (
    build_update_script,
    download_release_asset,
    is_newer_release,
    safe_extract_update_zip,
    verify_sha256_digest,
)


class FakeResponse:
    def __init__(self, data=b"", url="https://release-assets.githubusercontent.com/file", headers=None):
        self._stream = io.BytesIO(data)
        self._url = url
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def geturl(self):
        return self._url

    def read(self, size=-1):
        return self._stream.read(size)


class UpdateDownloadTests(unittest.TestCase):
    URL = (
        "https://github.com/zyronclipstudio-blip/OPOSITE/releases/download/"
        "v1.194/OPOSITE.zip"
    )

    def test_downloads_https_oposite_release_asset_with_content_length(self):
        payload = b"verified payload"
        response = FakeResponse(
            payload,
            headers={"Content-Length": str(len(payload))},
        )
        with patch("gui.update_manager.urllib.request.urlopen", return_value=response):
            self.assertEqual(download_release_asset(self.URL), payload)

    def test_rejects_non_oposite_or_non_https_urls_before_request(self):
        bad_urls = (
            "http://github.com/zyronclipstudio-blip/OPOSITE/releases/download/v1/a.zip",
            "https://evil.example/zyronclipstudio-blip/OPOSITE/releases/download/v1/a.zip",
            "https://github.com/someone/else/releases/download/v1/a.zip",
            "https://github.com/zyronclipstudio-blip/OPOSITE/releases/download/v1/OPOSITE-Setup.exe",
            "https://user@github.com/zyronclipstudio-blip/OPOSITE/releases/download/v1/a.zip",
        )
        for url in bad_urls:
            with self.subTest(url=url):
                with patch("gui.update_manager.urllib.request.urlopen") as open_url:
                    with self.assertRaises(ValueError):
                        download_release_asset(url)
                    open_url.assert_not_called()

    def test_rejects_untrusted_redirect_host(self):
        response = FakeResponse(
            b"payload",
            url="https://evil.example/payload",
            headers={"Content-Length": "7"},
        )
        with patch("gui.update_manager.urllib.request.urlopen", return_value=response):
            with self.assertRaisesRegex(ValueError, "untrusted host"):
                download_release_asset(self.URL)

    def test_enforces_download_size_limit_without_content_length(self):
        response = FakeResponse(b"0123456789", headers={})
        with patch("gui.update_manager.urllib.request.urlopen", return_value=response):
            with self.assertRaisesRegex(ValueError, "size limit"):
                download_release_asset(self.URL, max_bytes=5)

    def test_rejects_incomplete_content_length(self):
        response = FakeResponse(b"abc", headers={"Content-Length": "4"})
        with patch("gui.update_manager.urllib.request.urlopen", return_value=response):
            with self.assertRaisesRegex(ValueError, "incomplete"):
                download_release_asset(self.URL)


class FakeArchiveMember:
    filename = "OPOSITE/inflated.bin"
    file_size = 1
    compress_size = 1
    external_attr = 0

    def is_dir(self):
        return False


class FakeArchive:
    def infolist(self):
        return [FakeArchiveMember()]

    def open(self, _member):
        return io.BytesIO(b"decompressed bytes much larger than metadata")


class SafeUpdateExtractionTests(unittest.TestCase):
    def test_accepts_matching_release_sha256(self):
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
                archive.writestr("OPOSITE/_internal/runtime.dll", "runtime")
            with zipfile.ZipFile(archive_path) as archive:
                safe_extract_update_zip(archive, str(destination))
            self.assertEqual((destination / "OPOSITE" / "OPOSITE.exe").read_text(), "binary")
            self.assertEqual(
                (destination / "OPOSITE" / "_internal" / "runtime.dll").read_text(),
                "runtime",
            )

    def test_rejects_traversal_and_windows_special_paths(self):
        bad_names = (
            "../outside",
            "/outside",
            "C:/outside",
            r"..\outside",
            r"OPOSITE\..\outside",
            "OPOSITE/file:stream",
            "OPOSITE/NUL.txt",
            "OPOSITE/CON .txt",
            "OPOSITE/LPT1 .log",
            "OPOSITE/trailing-dot.",
            "OPOSITE/trailing-space ",
            "OPOSITE/bad?.dll",
        )
        for name in bad_names:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root:
                archive_path = Path(root) / "update.zip"
                with zipfile.ZipFile(archive_path, "w") as archive:
                    archive.writestr(name, "bad")
                with zipfile.ZipFile(archive_path) as archive:
                    with self.assertRaises(ValueError):
                        safe_extract_update_zip(archive, str(Path(root) / "new"))

    def test_rejects_duplicate_and_case_colliding_members(self):
        for names in (("OPOSITE/a.dll", "OPOSITE/a.dll"), ("OPOSITE/A.dll", "oposite/a.dll")):
            with self.subTest(names=names), tempfile.TemporaryDirectory() as root:
                archive_path = Path(root) / "update.zip"
                with zipfile.ZipFile(archive_path, "w") as archive:
                    for name in names:
                        archive.writestr(name, "data")
                with zipfile.ZipFile(archive_path) as archive:
                    with self.assertRaises(ValueError):
                        safe_extract_update_zip(archive, str(Path(root) / "new"))

    def test_rejects_file_directory_collisions(self):
        cases = (
            ("OPOSITE", "OPOSITE/OPOSITE.exe"),
            ("OPOSITE/OPOSITE.exe", "OPOSITE/OPOSITE.exe/child"),
        )
        for names in cases:
            with self.subTest(names=names), tempfile.TemporaryDirectory() as root:
                archive_path = Path(root) / "update.zip"
                with zipfile.ZipFile(archive_path, "w") as archive:
                    for name in names:
                        archive.writestr(name, "data")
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

    def test_rejects_actual_decompressed_data_larger_than_zip_metadata(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaisesRegex(ValueError, "declared size"):
                safe_extract_update_zip(FakeArchive(), str(Path(root) / "new"))

    def test_rejects_oversized_archive_and_member_count(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "update.zip"
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("OPOSITE/file", "12345")
            with zipfile.ZipFile(archive_path) as archive:
                with self.assertRaises(ValueError):
                    safe_extract_update_zip(
                        archive, str(Path(root) / "new"), max_uncompressed_bytes=4
                    )
                with self.assertRaises(ValueError):
                    safe_extract_update_zip(
                        archive, str(Path(root) / "new-members"), max_members=0
                    )


class ReleaseVersionTests(unittest.TestCase):
    def test_offers_only_newer_numeric_releases(self):
        self.assertTrue(is_newer_release("v1.195", "v1.194"))
        self.assertTrue(is_newer_release("v1.10", "v1.9"))
        self.assertFalse(is_newer_release("v1.194", "v1.205"))
        self.assertFalse(is_newer_release("v1.194", "v1.194"))
        self.assertFalse(is_newer_release("v1.194", "v1.194.0"))

    def test_unrecognized_release_tags_fail_closed(self):
        self.assertFalse(is_newer_release("latest", "v1.194"))
        self.assertTrue(is_newer_release("v1.194", "dev"))


class WindowsUpdateHandoffTests(unittest.TestCase):
    def test_update_script_keeps_backup_until_new_process_survives_startup(self):
        script = build_update_script(
            r"C:\Users\O'Brien\Programs\OPOSITE",
            r"C:\Users\O'Brien\Programs\.oposite-update\OPOSITE",
            r"C:\Users\O'Brien\Programs\OPOSITE.backup",
            1234,
            staging_parent=r"C:\Users\O'Brien\Programs\.oposite-update",
        )
        self.assertIn("Set-Location -LiteralPath (Split-Path -Parent $oldDir)", script)
        self.assertIn("Start-Process -FilePath $newExe -WorkingDirectory $oldDir -PassThru", script)
        self.assertIn("$newProcess.Refresh()", script)
        self.assertIn("$newProcess.HasExited", script)
        self.assertIn("$newProcess.MainWindowTitle -eq 'OPOSITE'", script)
        self.assertIn("$appReady", script)
        self.assertIn("$cleanupAttempt -lt 12", script)
        self.assertIn("$backupCleanupError = $_.Exception.Message", script)
        self.assertIn("Stop-Process -Id $newProcess.Id -Force", script)
        self.assertIn("Wait-Process -Id $newProcess.Id -Timeout 5", script)
        self.assertIn("$fallbackExe = Join-Path $oldDir 'OPOSITE.exe'", script)
        self.assertIn("Start-Process -FilePath $fallbackExe -WorkingDirectory $oldDir", script)
        self.assertIn("Move-Item -LiteralPath $backupDir -Destination $oldDir", script)
        self.assertIn("Remove-Item -LiteralPath $backupDir -Recurse -Force", script)
        self.assertIn("O''Brien", script)
        self.assertIn("$stagingParent", script)

    def test_update_script_rejects_invalid_process_ids_and_timeouts(self):
        with self.assertRaises(ValueError):
            build_update_script("old", "new", "backup", 0)
        with self.assertRaises(ValueError):
            build_update_script("old", "new", "backup", 1, startup_timeout_seconds=2)


if __name__ == "__main__":
    unittest.main()
