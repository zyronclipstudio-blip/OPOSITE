import base64
import hashlib
import unittest

from backend.mcp_auth import (
    hash_password, verify_password, new_opaque_token, token_digest,
    verify_pkce_s256, normalize_email,
)


class MCPAuthPrimitiveTests(unittest.TestCase):
    def test_password_hash_round_trip_and_unique_salts(self):
        password = "correct horse battery staple"
        first = hash_password(password)
        second = hash_password(password)
        self.assertNotEqual(first, second)
        self.assertTrue(verify_password(password, first))
        self.assertFalse(verify_password("wrong password", first))

    def test_password_policy(self):
        with self.assertRaises(ValueError):
            hash_password("short")

    def test_opaque_token_is_returned_once_and_digest_is_stable(self):
        token, digest = new_opaque_token()
        self.assertEqual(digest, token_digest(token))
        self.assertNotEqual(token, digest)

    def test_pkce_s256_valid_and_invalid(self):
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        self.assertTrue(verify_pkce_s256(verifier, challenge))
        self.assertFalse(verify_pkce_s256("too-short", challenge))
        self.assertFalse(verify_pkce_s256(verifier, "wrong"))

    def test_email_normalization(self):
        self.assertEqual(normalize_email("  Person@Example.com "), "person@example.com")
        with self.assertRaises(ValueError):
            normalize_email("not-an-email")


if __name__ == "__main__":
    unittest.main()
