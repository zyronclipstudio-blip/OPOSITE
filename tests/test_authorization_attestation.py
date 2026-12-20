"""Tests for session-scoped authorization without DNS ownership challenges."""

import unittest
from unittest.mock import patch

from backend import main


class _Table:
    def __init__(self, rows):
        self.rows = rows

    def select_match(self, **_kwargs):
        return self.rows


class AuthorizationAttestationTests(unittest.TestCase):
    def test_each_supported_authorization_basis_is_accepted(self):
        for authorization_type in ("asset", "bug_bounty", "client", "lab"):
            with self.subTest(authorization_type=authorization_type):
                rows = [{
                    "verified": True,
                    "authorization_type": authorization_type,
                    "authorization_attested_at": "2026-12-20T00:00:00+00:00",
                }]
                with patch.object(main, "_session_exists", return_value=True), \
                     patch.object(main, "_table", return_value=_Table(rows)):
                    self.assertTrue(main._is_authorized("session", "example.org"))

    def test_missing_attestation_is_rejected(self):
        rows = [{"verified": True, "authorization_type": None,
                 "authorization_attested_at": None}]
        with patch.object(main, "_session_exists", return_value=True), \
             patch.object(main, "_table", return_value=_Table(rows)):
            self.assertFalse(main._is_authorized("session", "example.org"))

    def test_unknown_authorization_basis_is_rejected(self):
        rows = [{"verified": True, "authorization_type": "anything",
                 "authorization_attested_at": "2026-12-20T00:00:00+00:00"}]
        with patch.object(main, "_session_exists", return_value=True), \
             patch.object(main, "_table", return_value=_Table(rows)):
            self.assertFalse(main._is_authorized("session", "example.org"))

    def test_invalid_session_is_rejected_before_lookup(self):
        with patch.object(main, "_session_exists", return_value=False), \
             patch.object(main, "_table") as table:
            self.assertFalse(main._is_authorized("invalid", "example.org"))
            table.assert_not_called()


if __name__ == "__main__":
    unittest.main()
