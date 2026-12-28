"""Safety and regression tests for OPOSITE's native workspace explorer."""

import tempfile
import unittest
from pathlib import Path

from gui.workspace import is_safe_text_file, read_text_preview


ROOT = Path(__file__).resolve().parents[1]


class WorkspaceFilePreviewTests(unittest.TestCase):
    def test_reads_small_utf8_text_without_modifying_it(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.py"
            path.write_text("print('local only')\n", encoding="utf-8")
            before = path.read_bytes()

            self.assertEqual(read_text_preview(path), "print('local only')\n")
            self.assertEqual(path.read_bytes(), before)

    def test_rejects_environment_and_private_key_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in (".env", ".env.production", "id_rsa", "server.pem", "app.key"):
                path = root / name
                path.write_text("not displayed", encoding="utf-8")
                with self.subTest(name=name):
                    self.assertFalse(is_safe_text_file(path))
                    with self.assertRaises(ValueError):
                        read_text_preview(path)

    def test_rejects_files_larger_than_one_megabyte(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.txt"
            path.write_bytes(b"a" * (1_000_001))
            with self.assertRaisesRegex(ValueError, "1 MB"):
                read_text_preview(path)

    def test_rejects_binary_and_non_utf8_files(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "image.bin"
            binary.write_bytes(b"\x00\x01")
            invalid = Path(directory) / "invalid.txt"
            invalid.write_bytes(b"\xff\xfe")
            with self.assertRaisesRegex(ValueError, "binary"):
                read_text_preview(binary)
            with self.assertRaisesRegex(ValueError, "UTF-8"):
                read_text_preview(invalid)

    def test_native_workbench_contains_editor_shell_and_terminal(self):
        source = (ROOT / "gui" / "workspace.py").read_text(encoding="utf-8")
        self.assertIn("tk.PanedWindow", source)
        self.assertIn("ttk.Treeview", source)
        self.assertIn("READ-ONLY PREVIEW", source)
        self.assertIn("LOCAL EXECUTION", source)
        self.assertIn("GUARDIAN ACTIVE", source)
        self.assertIn("self.app._header = top", source)
        self.assertIn("self._loaded_dirs.add(item_id)", source)


if __name__ == "__main__":
    unittest.main()
