"""Railway sandbox entrypoint for the private tools worker.

Production uses tools_service/Dockerfile and starts app:app directly.
The Railway preview runner starts from the repository root with
`uvicorn main:app`, so expose the worker ASGI app here as a tiny shim.
"""
from tools_service.app import app

__all__ = ["app"]
