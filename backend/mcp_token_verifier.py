"""Database-backed bearer-token verification for OPOSITE's MCP resource server.

The authorization server is implemented separately. This verifier accepts only
opaque access tokens whose hashes exist in the backend-only OAuth token tables.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

import httpx
from mcp.server.auth.provider import AccessToken, TokenVerifier

from backend.mcp_auth import token_digest


class OpositeTokenVerifier(TokenVerifier):
    """Validate active access tokens and resolve their OPOSITE account identity."""

    def __init__(
        self,
        supabase_url: str | None = None,
        service_role_key: str | None = None,
        resource_url: str | None = None,
    ) -> None:
        self.supabase_url = (supabase_url or os.environ.get("SUPABASE_URL", "")).rstrip("/")
        self.service_role_key = service_role_key or os.environ.get("SUPABASE_SERVICE_ROLE_KEY", "")
        self.resource_url = resource_url or os.environ.get("OPOSITE_MCP_RESOURCE_URL", "")
        if not self.supabase_url or not self.service_role_key or not self.resource_url:
            raise RuntimeError(
                "MCP OAuth verification requires SUPABASE_URL, "
                "SUPABASE_SERVICE_ROLE_KEY and OPOSITE_MCP_RESOURCE_URL."
            )

    async def verify_token(self, token: str) -> AccessToken | None:
        if not isinstance(token, str) or not token or len(token) > 512:
            return None
        headers = {
            "apikey": self.service_role_key,
            "Authorization": f"Bearer {self.service_role_key}",
        }
        params = {
            "select": (
                "token_type,scopes,expires_at,revoked_at,"
                "grant:oposite_oauth_grants(user_id,client_id,scopes,revoked_at,user:oposite_users(disabled_at,email_verified_at),client:oposite_oauth_clients(disabled_at))"
            ),
            "token_hash": f"eq.{token_digest(token)}",
            "token_type": "eq.access",
            "limit": "1",
        }
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.get(
                    f"{self.supabase_url}/rest/v1/oposite_oauth_tokens",
                    headers=headers,
                    params=params,
                )
                response.raise_for_status()
                rows: Any = response.json()
        except (httpx.HTTPError, ValueError, TypeError):
            return None

        if not isinstance(rows, list) or len(rows) != 1:
            return None
        row = rows[0]
        grant = row.get("grant")
        if isinstance(grant, list):
            grant = grant[0] if len(grant) == 1 else None
        if not isinstance(grant, dict):
            return None
        user = grant.get("user")
        client = grant.get("client")
        if isinstance(user, list):
            user = user[0] if len(user) == 1 else None
        if isinstance(client, list):
            client = client[0] if len(client) == 1 else None
        if not isinstance(user, dict) or not isinstance(client, dict):
            return None
        if user.get("disabled_at") or not user.get("email_verified_at") or client.get("disabled_at"):
            return None
        if row.get("revoked_at") or grant.get("revoked_at"):
            return None
        try:
            expires = datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00"))
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires <= datetime.now(timezone.utc):
                return None
        except (KeyError, TypeError, ValueError):
            return None

        user_id = grant.get("user_id")
        client_id = grant.get("client_id")
        if not isinstance(user_id, str) or not user_id or not isinstance(client_id, str) or not client_id:
            return None
        grant_scopes = grant.get("scopes") or []
        scopes = row.get("scopes") or grant_scopes
        if (
            not isinstance(grant_scopes, list)
            or not all(isinstance(scope, str) for scope in grant_scopes)
            or not isinstance(scopes, list)
            or not all(isinstance(scope, str) for scope in scopes)
            or not set(scopes).issubset(set(grant_scopes))
        ):
            return None

        return AccessToken(
            token=token,
            client_id=client_id,
            scopes=scopes,
            expires_at=int(expires.timestamp()),
            resource=self.resource_url,
            subject=user_id,
        )
