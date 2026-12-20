"""Regression tests for scanner subprocess environment isolation."""

import unittest

from engine.adapters.process_env import scanner_environment


class ScannerEnvironmentTests(unittest.TestCase):
    def test_internal_control_plane_secrets_are_removed(self):
        environment = scanner_environment({
            "PATH": "/usr/bin",
            "SUPABASE_URL": "https://database.invalid",
            "SUPABASE_SERVICE_ROLE_KEY": "must-not-leak",
            "TOOLS_SERVICE_TOKEN": "must-not-leak",
            "DATABASE_URL": "postgres://private",
            "POSTGRES_PASSWORD": "must-not-leak",
            "JWT_SECRET": "must-not-leak",
            "SESSION_SECRET": "must-not-leak",
            "OPOSITE_INTERNAL_TOKEN": "must-not-leak",
        })

        self.assertEqual(environment, {"PATH": "/usr/bin"})

    def test_tool_specific_credentials_remain_available(self):
        environment = scanner_environment({
            "PATH": "/usr/bin",
            "AWS_ACCESS_KEY_ID": "tool-access-key",
            "AWS_SECRET_ACCESS_KEY": "tool-secret-key",
            "GITHUB_TOKEN": "tool-token",
        })

        self.assertEqual(environment["PATH"], "/usr/bin")
        self.assertEqual(environment["AWS_ACCESS_KEY_ID"], "tool-access-key")
        self.assertEqual(environment["AWS_SECRET_ACCESS_KEY"], "tool-secret-key")
        self.assertEqual(environment["GITHUB_TOKEN"], "tool-token")


if __name__ == "__main__":
    unittest.main()
