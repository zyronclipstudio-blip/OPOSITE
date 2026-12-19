"""Safe transfer of adapter-referenced temporary files to the remote tools service."""

from __future__ import annotations

import base64
import binascii
import io
import os
import shutil
import stat
import tempfile
import zipfile
from pathlib import PurePosixPath

MAX_WORKSPACE_BYTES = 20 * 1024 * 1024
MAX_WORKSPACE_FILES = 500
REMOTE_PATH_MARKER = "__OPOSITE_TMP__/"


def _relative_temp_path(value: str) -> str | None:
    if not os.path.isabs(value):
        return None
    root = os.path.realpath(tempfile.gettempdir())
    absolute = os.path.realpath(value)
    try:
        if absolute == root or os.path.commonpath((root, absolute)) != root:
            return None
    except ValueError:
        return None
    return os.path.relpath(absolute, root).replace(os.sep, "/")


def prepare_workspace(cmd: list[str]) -> tuple[list[str], str | None, str]:
    """Replace explicit temporary-path argv values with safe remote placeholders."""
    root = os.path.realpath(tempfile.gettempdir())
    rewritten = list(cmd)
    references: dict[str, str] = {}

    for index, argument in enumerate(cmd[1:], start=1):
        prefix = ""
        candidate = argument
        if argument.startswith("--") and "=" in argument:
            prefix, candidate = argument.split("=", 1)
            prefix += "="

        relative = _relative_temp_path(candidate)
        if relative is None:
            continue

        local_path = os.path.join(root, *PurePosixPath(relative).parts)
        if not os.path.exists(local_path) and not os.path.isdir(os.path.dirname(local_path)):
            continue
        if os.path.islink(local_path):
            return cmd, None, f"Refusing to transfer a symbolic link: {candidate}"

        references[local_path] = relative
        rewritten[index] = prefix + REMOTE_PATH_MARKER + relative

    # Even a command with no explicit file arguments gets a private remote
    # working directory. This prevents outputs from one remote run being
    # visible to a later user's command in the shared service container.
    buffer = io.BytesIO()
    seen: set[str] = set()
    total_bytes = 0
    file_count = 0

    try:
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for local_path, relative in references.items():
                if os.path.isdir(local_path):
                    for current_root, directories, filenames in os.walk(local_path, followlinks=False):
                        directory_name = os.path.relpath(current_root, root).replace(os.sep, "/").rstrip("/") + "/"
                        if directory_name not in seen:
                            archive.writestr(directory_name, b"")
                            seen.add(directory_name)
                            file_count += 1
                            if file_count > MAX_WORKSPACE_FILES:
                                raise ValueError("Remote workspace exceeds the 500-entry transfer limit.")
                        for name in directories:
                            child = os.path.join(current_root, name)
                            if os.path.islink(child):
                                raise ValueError("Symbolic links are not supported in remote workspaces.")
                            child_name = os.path.relpath(child, root).replace(os.sep, "/").rstrip("/") + "/"
                            if child_name not in seen:
                                archive.writestr(child_name, b"")
                                seen.add(child_name)
                                file_count += 1
                                if file_count > MAX_WORKSPACE_FILES:
                                    raise ValueError("Remote workspace exceeds the 500-entry transfer limit.")
                        for name in filenames:
                            child = os.path.join(current_root, name)
                            if os.path.islink(child):
                                raise ValueError("Symbolic links are not supported in remote workspaces.")
                            arcname = os.path.relpath(child, root).replace(os.sep, "/")
                            if arcname in seen:
                                continue
                            size = os.path.getsize(child)
                            total_bytes += size
                            file_count += 1
                            if total_bytes > MAX_WORKSPACE_BYTES:
                                raise ValueError("Remote workspace exceeds the 20 MB transfer limit.")
                            if file_count > MAX_WORKSPACE_FILES:
                                raise ValueError("Remote workspace exceeds the 500-file transfer limit.")
                            archive.write(child, arcname=arcname)
                            seen.add(arcname)
                elif os.path.isfile(local_path):
                    if relative not in seen:
                        size = os.path.getsize(local_path)
                        total_bytes += size
                        file_count += 1
                        if total_bytes > MAX_WORKSPACE_BYTES:
                            raise ValueError("Remote workspace exceeds the 20 MB transfer limit.")
                        if file_count > MAX_WORKSPACE_FILES:
                            raise ValueError("Remote workspace exceeds the 500-file transfer limit.")
                        archive.write(local_path, arcname=relative)
                        seen.add(relative)
                elif relative not in seen:
                    archive.writestr(relative, b"")
                    file_count += 1
                    if file_count > MAX_WORKSPACE_FILES:
                        raise ValueError("Remote workspace exceeds the 500-file transfer limit.")
                    seen.add(relative)

        payload = buffer.getvalue()
        if len(payload) > MAX_WORKSPACE_BYTES:
            raise ValueError("Compressed remote workspace exceeds the 20 MB transfer limit.")
        return rewritten, base64.b64encode(payload).decode("ascii"), ""
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        return cmd, None, str(exc)


def restore_workspace(archive_b64: str) -> None:
    """Restore remote outputs, rejecting traversal and symbolic links."""
    try:
        payload = base64.b64decode(archive_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Tools-service returned an invalid workspace archive.") from exc
    if len(payload) > MAX_WORKSPACE_BYTES:
        raise ValueError("Tools-service workspace response exceeded the 20 MB limit.")

    root = os.path.realpath(tempfile.gettempdir())
    total_bytes = 0
    entry_count = 0
    with zipfile.ZipFile(io.BytesIO(payload), "r") as archive:
        for info in archive.infolist():
            entry_count += 1
            if entry_count > MAX_WORKSPACE_FILES:
                raise ValueError("Tools-service returned more than 500 workspace entries.")
            normalized_name = info.filename.replace(chr(92), "/")
            if info.is_dir():
                normalized_name = normalized_name.rstrip("/")
            relative = PurePosixPath(normalized_name)
            if (
                not normalized_name
                or normalized_name.startswith("/")
                or relative.is_absolute()
                or not relative.parts
                or ":" in relative.parts[0]
                or any(part in ("", ".", "..") for part in normalized_name.split("/"))
            ):
                raise ValueError("Tools-service returned an unsafe workspace path.")
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ValueError("Tools-service returned a symbolic link; refusing to restore it.")

            destination = os.path.abspath(os.path.join(root, *relative.parts))
            if os.path.commonpath((root, destination)) != root:
                raise ValueError("Tools-service returned a path outside the temporary workspace.")
            ancestor = destination
            while ancestor != root:
                if os.path.islink(ancestor):
                    raise ValueError("Tools-service output would overwrite a path through a local symbolic link.")
                ancestor = os.path.dirname(ancestor)
            if info.is_dir():
                os.makedirs(destination, exist_ok=True)
                continue

            total_bytes += info.file_size
            if total_bytes > MAX_WORKSPACE_BYTES:
                raise ValueError("Tools-service returned a workspace larger than the 20 MB limit.")
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            with archive.open(info, "r") as source, open(destination, "wb") as target:
                shutil.copyfileobj(source, target)
