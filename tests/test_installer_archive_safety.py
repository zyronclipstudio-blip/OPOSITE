"""Regression tests for safe extraction of downloaded tool archives."""

import os
import tempfile
import unittest
import zipfile
from unittest.mock import patch
from pathlib import Path

from engine import registry
from engine.installer import (
    _DOCKER_IMAGE_TOOLS, _GIT_SCRIPT_TOOLS, _INSTALL_COMMANDS,
    _MANUAL_DOWNLOAD_URLS, _UNSUPPORTED_RUNTIME_TOOLS, _ARCHIVED_UPSTREAM_TOOLS, _safe_extract_zip,
)


class InstallerArchiveSafetyTests(unittest.TestCase):
    def test_manual_download_links_are_clean_https_upstream_urls(self):
        from urllib.parse import urlsplit

        for binary, url in _MANUAL_DOWNLOAD_URLS.items():
            with self.subTest(binary=binary):
                parsed = urlsplit(url)
                self.assertEqual(parsed.scheme, "https")
                self.assertTrue(parsed.hostname)
                self.assertIsNone(parsed.username)
                self.assertIsNone(parsed.password)
                self.assertNotIn(" ", url)

    def test_script_installer_keys_match_registered_binary_names(self):
        # Adapters request these exact names; mismatches fall through to a
        # GitHub release lookup even though these projects publish no release.
        self.assertIn("enum4linux-ng", _GIT_SCRIPT_TOOLS)
        self.assertIn("xxexploiter", _GIT_SCRIPT_TOOLS)
        self.assertNotIn("enum4linux-ng.py", _GIT_SCRIPT_TOOLS)
        self.assertNotIn("xxexploiter.py", _GIT_SCRIPT_TOOLS)

    def test_every_registered_binary_has_an_install_or_explicit_fallback_route(self):
        routed = (
            set(_INSTALL_COMMANDS)
            | set(_GIT_SCRIPT_TOOLS)
            | set(_MANUAL_DOWNLOAD_URLS)
            | set(_UNSUPPORTED_RUNTIME_TOOLS)
            | set(_ARCHIVED_UPSTREAM_TOOLS)
            | set(_DOCKER_IMAGE_TOOLS)
        )
        missing = {
            binary for binary in registry._BINARY_NAMES.values()
            if binary is not None and binary not in routed
        }
        self.assertEqual(missing, set())

    def test_zap_scan_wrappers_use_the_official_local_docker_image(self):
        expected_image = "ghcr.io/zaproxy/zaproxy:stable"
        self.assertEqual(_DOCKER_IMAGE_TOOLS["zap-baseline.py"], (expected_image, "zap-baseline.py"))
        self.assertEqual(_DOCKER_IMAGE_TOOLS["zap-full-scan.py"], (expected_image, "zap-full-scan.py"))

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

    def test_crackmapexec_accepts_an_installed_netexec_alias(self):
        from engine import installer

        with patch("engine.installer.shutil.which", side_effect=lambda name: "nxc.exe" if name == "nxc" else None):
            self.assertTrue(installer.offer_install("crackmapexec", lambda _prompt: False))

    def test_terrascan_is_explicitly_marked_as_archived_upstream(self):
        self.assertIn("terrascan", _ARCHIVED_UPSTREAM_TOOLS)
        self.assertIn("archived", _ARCHIVED_UPSTREAM_TOOLS["terrascan"].lower())

    def test_archive_refuses_to_overwrite_existing_tool_files(self):
        with tempfile.TemporaryDirectory() as root:
            archive_path = Path(root) / "tool.zip"
            destination = Path(root) / "tools"
            destination.mkdir()
            existing = destination / "bin" / "tool.exe"
            existing.parent.mkdir()
            existing.write_text("keep me", encoding="utf-8")
            with zipfile.ZipFile(archive_path, "w") as archive:
                archive.writestr("bin/tool.exe", "replace me")
            with zipfile.ZipFile(archive_path) as archive:
                with self.assertRaises(FileExistsError):
                    _safe_extract_zip(archive, str(destination))
            self.assertEqual(existing.read_text(encoding="utf-8"), "keep me")

    def test_archive_rejects_dot_segment_zip_slip_paths(self):
        unsafe_names = ("./../../outside.txt", r".\\..\\outside.txt", "folder/../outside.txt")
        for name in unsafe_names:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root:
                archive_path = Path(root) / "tool.zip"
                with zipfile.ZipFile(archive_path, "w") as archive:
                    archive.writestr(name, "unsafe")
                with zipfile.ZipFile(archive_path) as archive:
                    with self.assertRaises(ValueError):
                        _safe_extract_zip(archive, str(Path(root) / "tools"))

    def test_explicit_windows_unsupported_tools_do_not_get_pip_windows_routes(self):
        self.assertIn("njsscan", _UNSUPPORTED_RUNTIME_TOOLS)
        self.assertIn("changeme", _UNSUPPORTED_RUNTIME_TOOLS)
        self.assertIn("crackmapexec", _UNSUPPORTED_RUNTIME_TOOLS)
        self.assertNotIn("winget", _INSTALL_COMMANDS["njsscan"])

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
