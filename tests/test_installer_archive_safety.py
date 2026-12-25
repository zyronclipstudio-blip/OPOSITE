"""Regression tests for safe extraction of downloaded tool archives."""

import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from engine import registry
from engine.installer import (
    _DOCKER_IMAGE_TOOLS, _GIT_SCRIPT_TOOLS, _INSTALL_COMMANDS,
    _MANUAL_DOWNLOAD_URLS, _UNSUPPORTED_RUNTIME_TOOLS, _safe_extract_zip,
)


class InstallerArchiveSafetyTests(unittest.TestCase):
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
