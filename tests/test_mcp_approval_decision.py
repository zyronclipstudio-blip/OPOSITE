import asyncio
import json
import unittest
from unittest.mock import patch

from starlette.requests import Request

from backend import mcp_oauth_server as oauth


class MCPApprovalDecisionTests(unittest.TestCase):
    APPROVAL_ID = "9e5ecfcb-1a5b-4b77-9780-63a7a255f001"
    USER_ID = "00000000-0000-4000-8000-000000000001"
    SESSION_ID = "00000000-0000-4000-8000-000000000002"
    RAW_SESSION = "test-browser-session"
    CSRF = "test-csrf-token"

    def _request(self, body):
        encoded = json.dumps(body).encode()

        async def receive():
            return {"type": "http.request", "body": encoded, "more_body": False}

        return Request({
            "type": "http",
            "method": "POST",
            "path": f"/auth/approvals/{self.APPROVAL_ID}/decision",
            "headers": [
                (b"content-type", b"application/json"),
                (b"cookie", f"{oauth.COOKIE_NAME}={self.RAW_SESSION}".encode()),
                (b"x-oposite-csrf", self.CSRF.encode()),
            ],
            "query_string": b"",
            "server": ("oposite.example", 443),
            "client": ("203.0.113.20", 1234),
            "scheme": "https",
        }, receive)

    def _action(self, risk="active"):
        return {
            "approval_id": self.APPROVAL_ID,
            "user_id": self.USER_ID,
            "client_id": "client-1",
            "request_text": "check example.com for open ports",
            "tool": "port_scan",
            "target": "example.com",
            "risk": risk,
            "status": "pending",
            "expires_at": (oauth._now() + oauth.timedelta(minutes=5)).isoformat(),
        }

    def _common_patches(self, action):
        return (
            patch.object(oauth, "_auth_rate_limit", return_value=None),
            patch.object(oauth, "_session", return_value=({"user_id": self.USER_ID}, None)),
            patch.object(oauth, "_require_csrf", return_value=True),
            patch.object(oauth, "_select", side_effect=[
                [{"csrf_hash": oauth.token_digest(self.CSRF)}],
                [action],
            ]),
            patch.object(oauth, "_event"),
        )

    def test_active_approval_requires_explicit_authorization_attestation(self):
        patches = self._common_patches(self._action())
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
             patch.object(oauth, "_insert") as insert, \
             patch.object(oauth, "_patch") as update:
            response = asyncio.run(oauth.decide_approval(
                self.APPROVAL_ID, self._request({"decision": "approve"})
            ))
        self.assertEqual(response.status_code, 400)
        self.assertIn("explicit permission", response.body.decode())
        insert.assert_not_called()
        update.assert_not_called()

    def test_active_approval_creates_session_bound_target_attestation(self):
        action = self._action()
        updated = {**action, "status": "approved", "execution_session_id": self.SESSION_ID}
        patches = self._common_patches(action)
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
             patch.object(oauth, "_insert", side_effect=[
                 [{"session_id": self.SESSION_ID}],
                 [{"id": 1}],
             ]) as insert, \
             patch.object(oauth, "_patch", return_value=[updated]) as update:
            response = asyncio.run(oauth.decide_approval(
                self.APPROVAL_ID,
                self._request({
                    "decision": "approve",
                    "authorization_confirmed": True,
                    "authorization_type": "bug_bounty",
                    "authorization_reference": "https://example.com/security",
                }),
            ))
        self.assertTrue(response["ok"])
        self.assertTrue(response["execution_ready"])
        self.assertFalse(response["will_execute"])
        self.assertEqual(insert.call_count, 2)
        authorization = insert.call_args_list[1].args[1]
        self.assertEqual(authorization["session_id"], self.SESSION_ID)
        self.assertEqual(authorization["target"], "example.com")
        self.assertEqual(authorization["authorization_type"], "bug_bounty")
        update.assert_called_once()
        self.assertEqual(update.call_args.args[2]["execution_session_id"], self.SESSION_ID)

    def test_passive_approval_does_not_require_active_target_attestation(self):
        action = self._action(risk="passive")
        updated = {**action, "status": "approved", "execution_session_id": self.SESSION_ID}
        patches = self._common_patches(action)
        with patches[0], patches[1], patches[2], patches[3], patches[4], \
             patch.object(oauth, "_insert", return_value=[{"session_id": self.SESSION_ID}]) as insert, \
             patch.object(oauth, "_patch", return_value=[updated]) as update:
            response = asyncio.run(oauth.decide_approval(
                self.APPROVAL_ID, self._request({"decision": "approve"})
            ))
        self.assertTrue(response["execution_ready"])
        insert.assert_called_once()
        update.assert_called_once()


if __name__ == "__main__":
    unittest.main()
