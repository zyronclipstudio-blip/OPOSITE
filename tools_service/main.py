"""Development entrypoint for Railway's FastAPI preview runner.

The production image runs app:app from /app and copies guardian beside it.
The preview runner starts from tools_service/, so add the repository root to
sys.path before importing app; this keeps the shared guardian package visible.
"""
from pathlib import Path
import sys

_REPOSITORY_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPOSITORY_ROOT not in sys.path:
    sys.path.insert(0, _REPOSITORY_ROOT)

from app import app

__all__ = ["app"]
