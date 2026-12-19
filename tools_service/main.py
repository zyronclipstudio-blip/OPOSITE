"""Railway development-server entrypoint for the tools-service.

The production Docker image starts `app:app` directly. Railway's sandbox
preview currently detects FastAPI services using `uvicorn main:app`, so
this tiny shim keeps that preview command compatible without changing the
production container command.
"""

from app import app

__all__ = ["app"]
