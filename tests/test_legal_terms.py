"""Tests for canonical authorized-use terms and acceptance evidence."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from gui import legal_terms


class LegalTermsTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.path = Path(self.tempdir.name) / "terms_acceptance.json"
        self.terms = legal_terms.load_terms()

    def test_canonical_terms_cover_authorization_scope_risk_and_liability(self):
        formatted = legal_terms.format_terms(self.terms).lower()
        for phrase in (
            "explicit, current permission",
            "prohibited use",
            "does not independently verify permission",
            "technically restrict commands",
            "service disruption",
            "you are responsible",
            "cannot lawfully be excluded or limited",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, formatted)

    def test_desktop_requires_versioned_acceptance_and_rechecks_content_hash(self):
        source = (Path(__file__).resolve().parents[1] / "gui" / "oposite_gui.py").read_text(encoding="utf-8")
        self.assertIn("acceptance_is_current(marker, terms)", source)
        self.assertIn("write_acceptance_record(marker, terms)", source)
        self.assertIn('return os.path.join(folder, "terms_acceptance.json")', source)
        self.assertNotIn('return os.path.join(folder, "accepted_terms")', source)

    def test_website_renders_the_same_shared_terms_file(self):
        source = (Path(__file__).resolve().parents[1] / "site" / "pages" / "legal.js").read_text(encoding="utf-8")
        self.assertIn('import terms from "../data/authorized-use-terms.json"', source)
        self.assertIn("terms.sections.map", source)
        self.assertIn("terms.agreement", source)

    def test_acceptance_record_stores_version_hash_and_utc_timestamp(self):
        fixed = datetime(2027, 1, 2, 12, 30, tzinfo=timezone.utc)
        record = legal_terms.write_acceptance_record(self.path, self.terms, fixed)
        self.assertEqual(record["terms_version"], self.terms["version"])
        self.assertEqual(record["accepted_at"], "2027-01-02T12:30:00+00:00")
        self.assertEqual(record["status"], "accepted")
        self.assertEqual(len(record["terms_sha256"]), 64)
        self.assertTrue(legal_terms.acceptance_is_current(self.path, self.terms))

    def test_legacy_plain_text_acceptance_marker_is_not_accepted(self):
        self.path.write_text("accepted\n", encoding="utf-8")
        self.assertFalse(legal_terms.acceptance_is_current(self.path, self.terms))

    def test_missing_or_corrupt_acceptance_record_is_not_accepted(self):
        self.assertFalse(legal_terms.acceptance_is_current(self.path, self.terms))
        self.path.write_text("{broken", encoding="utf-8")
        self.assertFalse(legal_terms.acceptance_is_current(self.path, self.terms))

    def test_changed_terms_version_or_hash_requires_new_acceptance(self):
        legal_terms.write_acceptance_record(self.path, self.terms)
        changed_version = dict(self.terms, version="future-version")
        changed_content = dict(self.terms, agreement=self.terms["agreement"] + " Updated.")
        self.assertFalse(legal_terms.acceptance_is_current(self.path, changed_version))
        self.assertFalse(legal_terms.acceptance_is_current(self.path, changed_content))

    def test_naive_or_non_utc_acceptance_timestamp_is_rejected(self):
        naive = datetime(2027, 1, 2, 12, 30)
        with self.assertRaisesRegex(ValueError, "timezone-aware UTC"):
            legal_terms.write_acceptance_record(self.path, self.terms, naive)
        non_utc = datetime(2027, 1, 2, 12, 30, tzinfo=timezone(timedelta(hours=1)))
        with self.assertRaisesRegex(ValueError, "timezone-aware UTC"):
            legal_terms.write_acceptance_record(self.path, self.terms, non_utc)

    def test_tampered_or_invalid_acceptance_fields_are_rejected(self):
        legal_terms.write_acceptance_record(self.path, self.terms)
        record = json.loads(self.path.read_text(encoding="utf-8"))
        record["terms_sha256"] = "0" * 64
        self.path.write_text(json.dumps(record), encoding="utf-8")
        self.assertFalse(legal_terms.acceptance_is_current(self.path, self.terms))
        record["terms_sha256"] = legal_terms._canonical_hash(self.terms)
        record["accepted_at"] = "2027-01-02T10:00:00"
        self.path.write_text(json.dumps(record), encoding="utf-8")
        self.assertFalse(legal_terms.acceptance_is_current(self.path, self.terms))

    def test_terms_loader_fails_closed_when_the_bundled_file_is_missing(self):
        with patch.object(legal_terms, "TERMS_PATH", self.path.with_name("missing.json")):
            with self.assertRaises(legal_terms.TermsError):
                legal_terms.load_terms()

    def test_record_write_leaves_no_temporary_file(self):
        legal_terms.write_acceptance_record(self.path, self.terms)
        self.assertTrue(self.path.is_file())
        self.assertEqual(list(self.path.parent.glob(".terms-acceptance-*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
