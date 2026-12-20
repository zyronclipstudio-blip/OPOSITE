"""Build a minimal environment for third-party scanner subprocesses.

The backend and tools worker keep internal credentials in their own process
environment. Scanner binaries and third-party packages must not inherit those
credentials merely because OPOSITE launches them.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

_INTERNAL_ENV_PREFIXES = (
    "SUPABASE_",
    "POSTGRES_",
    "OPOSITE_INTERNAL_",
)
_INTERNAL_ENV_NAMES = {
    "DATABASE_URL",
    "TOOLS_SERVICE_TOKEN",
    "JWT_SECRET",
    "SESSION_SECRET",
    "APP_SECRET",
    "SECRET_KEY",
}


def scanner_environment(source: Mapping[str, str] | None = None) -> dict[str, str]:
    """Copy the process environment without backend/worker control-plane secrets.

    Tool-specific credentials (for example AWS credentials deliberately
    configured for cloud-audit tools) remain available. OPOSITE's own database
    and service-to-service credentials never cross into a scanner process.
    """
    environment = dict(os.environ if source is None else source)
    return {
        key: value
        for key, value in environment.items()
        if key not in _INTERNAL_ENV_NAMES
        and not key.startswith(_INTERNAL_ENV_PREFIXES)
    }
