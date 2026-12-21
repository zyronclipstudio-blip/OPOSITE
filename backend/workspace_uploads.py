"""Validation and materialization for user-supplied local analysis workspaces."""

from __future__ import annotations

import base64
import binascii
import os
from pathlib import PurePosixPath

MAX_UPLOAD_BYTES = 20 * 1024 * 1024

FILE_WORKSPACE_TOOLS = {
    "hash_crack_scan",
    "code_scan",
    "dependency_scan",
    "python_code_scan",
    "go_code_scan",
    "node_code_scan",
    "ruby_code_scan",
    "iac_scan",
    "mobile_scan",
}
REPO_FILE_TOOLS = {"secret_scan", "verified_secret_scan"}
REMOTE_REPO_TOOLS = {"verified_secret_scan"}


def is_remote_repository_target(target: str) -> bool:
    return target.startswith(("https://", "http://", "git@"))


def _safe_relative_path(value: str) -> PurePosixPath:
    normalized = value.replace(chr(92), "/")
    parts = normalized.split("/")
    relative = PurePosixPath(normalized)
    if (
        not normalized
        or normalized.startswith("/")
        or ":" in parts[0]
        or any(part in ("", ".", "..") for part in parts)
        or relative.is_absolute()
    ):
        raise ValueError("Uploaded paths must be relative and cannot contain empty, '.' or '..' path segments.")
    return relative


def write_uploaded_workspace(files, root: str) -> tuple[list[str], int]:
    written: list[str] = []
    seen: set[str] = set()
    total_bytes = 0

    for upload in files:
        relative = _safe_relative_path(upload.path)
        relative_name = relative.as_posix()
        if relative_name in seen:
            raise ValueError(f"Duplicate uploaded path: {relative_name}")
        seen.add(relative_name)

        try:
            data = base64.b64decode(upload.content_base64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError(f"Invalid base64 content for {relative_name}.") from exc

        total_bytes += len(data)
        if total_bytes > MAX_UPLOAD_BYTES:
            raise ValueError("Uploaded workspace exceeds the 20 MB total limit.")

        destination = os.path.abspath(os.path.join(root, *relative.parts))
        if os.path.commonpath((root, destination)) != root:
            raise ValueError("Uploaded path escaped the workspace directory.")
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        with open(destination, "xb") as output:
            output.write(data)
        written.append(relative_name)

    return written, total_bytes


def select_uploaded_target(
    parsed_target: str | None,
    workspace_path: str | None,
    workspace_root: str,
    uploaded_paths: list[str],
) -> str:
    requested = workspace_path or parsed_target or ""
    if requested:
        normalized = requested.replace(chr(92), "/")
        while normalized.startswith("./"):
            normalized = normalized[2:]
        try:
            relative = _safe_relative_path(normalized)
            candidate = os.path.abspath(os.path.join(workspace_root, *relative.parts))
        except ValueError:
            candidate = ""

        if candidate and os.path.commonpath((workspace_root, candidate)) == workspace_root:
            if os.path.exists(candidate):
                return candidate
        if workspace_path or parsed_target:
            raise ValueError("The selected target path was not found in the uploaded files.")

    if len(uploaded_paths) == 1:
        relative = _safe_relative_path(uploaded_paths[0])
        return os.path.join(workspace_root, *relative.parts)
    return workspace_root
