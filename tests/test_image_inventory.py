"""Tests for the cloud worker image size guard."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tools_service.check_image_inventory import image_size_bytes


class ImageSizeTests(unittest.TestCase):
    @patch("tools_service.check_image_inventory.subprocess.run")
    def test_reads_docker_image_size(self, mock_run):
        mock_run.return_value = SimpleNamespace(returncode=0, stdout="123456789\n", stderr="")
        self.assertEqual(image_size_bytes("oposite-tools-service:ci"), 123456789)

    @patch("tools_service.check_image_inventory.subprocess.run")
    def test_docker_inspect_failure_is_reported(self, mock_run):
        mock_run.return_value = SimpleNamespace(returncode=1, stdout="", stderr="No such image")
        with self.assertRaisesRegex(RuntimeError, "No such image"):
            image_size_bytes("missing:image")

    @patch("tools_service.check_image_inventory.subprocess.run")
    def test_invalid_docker_size_is_reported(self, mock_run):
        mock_run.return_value = SimpleNamespace(returncode=0, stdout="unknown", stderr="")
        with self.assertRaisesRegex(RuntimeError, "invalid image size"):
            image_size_bytes("oposite-tools-service:ci")


if __name__ == "__main__":
    unittest.main()
