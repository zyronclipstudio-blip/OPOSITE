"""Metagoofil document-type and result-limit profile tests."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from parser.dictionary import parse
from engine.adapters import metagoofil_adapter
from gui.tool_operations import build_operation_intent

class MetagoofilOperationTests(unittest.TestCase):
    def test_parser_maps_document_type_and_limit(self):
        pdf = parse("find document metadata for example.com using pdf files")
        self.assertEqual(pdf.extra, {"file_types": ["pdf"]})
        word = parse("find document metadata for example.com using word files")
        self.assertEqual(word.extra, {"file_types": ["doc", "docx"]})
        limit = parse("find document metadata for example.com with a limit of 50 documents")
        self.assertEqual(limit.extra, {"limit": 50})

    def test_gui_operation_uses_parser(self):
        intent = build_operation_intent("metadata_scan", "example.com", "PDF files only")
        self.assertEqual(intent.extra, {"file_types": ["pdf"]})

    def test_adapter_uses_bounded_allowlisted_options(self):
        process = SimpleNamespace(returncode=0, stdout="", stderr="")
        with patch.object(metagoofil_adapter, "check_binary", return_value=True), patch.object(metagoofil_adapter.tempfile, "mkdtemp", return_value="/tmp/meta"), patch.object(metagoofil_adapter, "run", return_value=process) as run, patch.object(metagoofil_adapter.shutil, "rmtree") as cleanup:
            result = metagoofil_adapter.scan("example.com", options={"file_types": ["pdf"], "limit": 50})
        self.assertTrue(result.ok)
        command = run.call_args.args[0]
        self.assertEqual(command[0:6], ["metagoofil", "-d", "example.com", "-t", "pdf", "-l"])
        self.assertIn("50", command)
        cleanup.assert_called_once_with("/tmp/meta", ignore_errors=True)

    def test_invalid_options_do_not_execute(self):
        with patch.object(metagoofil_adapter, "check_binary", return_value=True), patch.object(metagoofil_adapter, "run") as run:
            result = metagoofil_adapter.scan("example.com", options={"file_types": ["--help"]})
        self.assertFalse(result.ok)
        run.assert_not_called()

if __name__ == "__main__":
    unittest.main()
