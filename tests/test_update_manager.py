"""Regression tests for OPOSITE's verified Windows installer updater."""

import hashlib
import io
import unittest
from unittest.mock import patch

from gui.update_manager import (
    build_update_script,
    download_release_asset,
    is_newer_release,
    verify_sha256_digest,
)


class FakeResponse:
    def __init__(
        self,
        data=b"",
        url="https://release-assets.githubusercontent.com/file",
        headers=None,
    ):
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
        "v1.194/OPOSITE-Setup.exe"
    )

    def test_downloads_https_oposite_installer_with_content_length(self):
        payload = b"verified installer payload"
        response = FakeResponse(
            payload,
            headers={"Content-Length": str(len(payload))},
        )
        with patch("gui.update_manager.urllib.request.urlopen", return_value=response):
            self.assertEqual(download_release_asset(self.URL), payload)

    def test_download_reports_real_byte_progress(self):
        payload = b"x" * (1024 * 1024 + 17)
        response = FakeResponse(
            payload,
            headers={"Content-Length": str(len(payload))},
        )
        progress = []
        with patch("gui.update_manager.urllib.request.urlopen", return_value=response):
            downloaded = download_release_asset(
                self.URL,
                progress_callback=lambda received, total: progress.append((received, total)),
            )
        self.assertEqual(downloaded, payload)
        self.assertTrue(progress)
        self.assertEqual(progress[-1], (len(payload), len(payload)))
        self.assertEqual([received for received, _ in progress], sorted(received for received, _ in progress))

    def test_rejects_non_oposite_non_https_and_zip_urls_before_request(self):
        bad_urls = (
            "http://github.com/zyronclipstudio-blip/OPOSITE/releases/download/v1/OPOSITE-Setup.exe",
            "https://evil.example/zyronclipstudio-blip/OPOSITE/releases/download/v1/OPOSITE-Setup.exe",
            "https://github.com/someone/else/releases/download/v1/OPOSITE-Setup.exe",
            "https://github.com/zyronclipstudio-blip/OPOSITE/releases/download/v1/OPOSITE.zip",
            "https://github.com/zyronclipstudio-blip/OPOSITE/releases/download/v1%2F..%2Fv2/OPOSITE-Setup.exe",
            "https://github.com/zyronclipstudio-blip/OPOSITE/releases/download/v1/OPOSITE-Setup.exe?redirect=1",
            "https://user@github.com/zyronclipstudio-blip/OPOSITE/releases/download/v1/OPOSITE-Setup.exe",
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

    def test_rejects_invalid_size_limit(self):
        with self.assertRaises(ValueError):
            download_release_asset(self.URL, max_bytes=0)


class ReleaseIntegrityTests(unittest.TestCase):
    def test_accepts_matching_release_sha256(self):
        payload = b"trusted release installer bytes"
        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
        verify_sha256_digest(payload, digest)

    def test_rejects_missing_malformed_and_mismatched_release_digest(self):
        for digest in ("", "md5:" + "0" * 32, "sha256:bad", "sha256:" + "0" * 64):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                verify_sha256_digest(b"release", digest)

    def test_rejects_non_byte_payload(self):
        with self.assertRaises(TypeError):
            verify_sha256_digest("not bytes", "sha256:" + "0" * 64)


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
    def test_update_script_uses_inno_installer_and_preserves_uninstaller(self):
        script = build_update_script(
            r"C:\Users\O'Brien\Programs\OPOSITE",
            r"C:\Users\O'Brien\AppData\Local\Temp\OPOSITE-Setup.exe",
            r"C:\Users\O'Brien\Programs\OPOSITE.backup",
            1234,
            staging_parent=r"C:\Users\O'Brien\AppData\Local\Temp\oposite-update",
        )

        self.assertIn("Set-Location -LiteralPath (Split-Path -Parent $oldDir)", script)
        self.assertIn("$backupCopyStarted = $true", script)
        self.assertIn("Copy-Item -LiteralPath $oldDir -Destination $backupDir -Recurse -Force", script)
        self.assertIn("$backupCopyStarted -and -not $backupCreated", script)
        self.assertIn("Start-Process -FilePath $installerPath", script)
        self.assertIn("/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-", script)
        self.assertIn("/CLOSEAPPLICATIONS /NORESTARTAPPLICATIONS /DIR=", script)
        self.assertIn("unins000.exe", script)
        self.assertIn("unins000.dat", script)
        self.assertIn("$newProcess.MainWindowTitle -eq 'OPOSITE'", script)
        self.assertIn("$cleanupAttempt -lt 12", script)
        self.assertIn("Stop-Process -Id $newProcess.Id -Force", script)
        self.assertIn("Move-Item -LiteralPath $backupDir -Destination $oldDir", script)
        self.assertIn("Start-Process -FilePath $fallbackExe -WorkingDirectory $oldDir", script)
        self.assertIn("O''Brien", script)
        self.assertIn("$stagingParent", script)

    def test_update_script_rejects_invalid_process_ids_and_timeouts(self):
        with self.assertRaises(ValueError):
            build_update_script("old", "installer.exe", "backup", 0)
        with self.assertRaises(ValueError):
            build_update_script("old", "installer.exe", "backup", 1, startup_timeout_seconds=2)


if __name__ == "__main__":
    unittest.main()
