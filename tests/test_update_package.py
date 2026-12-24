"""Tests for integrity verification of OPOSITE update installers."""
import hashlib
import unittest

from gui.updater import verify_sha256


class UpdatePackageTests(unittest.TestCase):
    def test_accepts_matching_sha256(self):
        payload = b"OPOSITE update installer"
        verify_sha256(payload, hashlib.sha256(payload).hexdigest())

    def test_accepts_github_sha256_prefix(self):
        payload = b"OPOSITE update installer"
        verify_sha256(payload, "sha256:" + hashlib.sha256(payload).hexdigest())

    def test_rejects_missing_or_malformed_digest(self):
        for digest in ("", "not-a-digest", "0" * 63):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                verify_sha256(b"payload", digest)

    def test_rejects_digest_mismatch(self):
        with self.assertRaises(ValueError):
            verify_sha256(b"payload", "0" * 64)


if __name__ == "__main__":
    unittest.main()
