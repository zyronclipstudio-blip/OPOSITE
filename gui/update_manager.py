"""Safe download, integrity, and extraction helpers for OPOSITE's self-updater."""

import hashlib
import ntpath
import os
import re
import stat
import urllib.parse
import urllib.request
import zipfile


_RELEASE_PATH_PREFIX = "/zyronclipstudio-blip/OPOSITE/releases/download/"
_RELEASE_REDIRECT_HOSTS = {
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
    "github-releases.githubusercontent.com",
}
_WINDOWS_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
    *(f"{prefix}{digit}" for prefix in ("COM", "LPT") for digit in ("¹", "²", "³")),
}


def download_release_asset(
    url: str,
    *,
    max_bytes: int = 500_000_000,
    timeout: int = 120,
) -> bytes:
    """Download only an OPOSITE GitHub release asset with a strict byte cap."""
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Update download URL has an invalid port") from exc
    if (
        parsed.scheme != "https"
        or (parsed.hostname or "").lower() != "github.com"
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or not parsed.path.startswith(_RELEASE_PATH_PREFIX)
        or not parsed.path.endswith("/OPOSITE.zip")
        or parsed.fragment
    ):
        raise ValueError("Update download URL is not an OPOSITE GitHub release asset")
    if max_bytes <= 0:
        raise ValueError("Update download size limit must be positive")

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "OPOSITE-desktop", "Accept": "application/octet-stream"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        final_url = urllib.parse.urlsplit(response.geturl())
        if (
            final_url.scheme != "https"
            or (final_url.hostname or "").lower() not in _RELEASE_REDIRECT_HOSTS
            or final_url.username is not None
            or final_url.password is not None
        ):
            raise ValueError("Update download redirected to an untrusted host")

        length_header = response.headers.get("Content-Length")
        expected_length = None
        if length_header is not None:
            try:
                expected_length = int(length_header)
            except (TypeError, ValueError) as exc:
                raise ValueError("Update download has an invalid Content-Length") from exc
            if expected_length < 0 or expected_length > max_bytes:
                raise ValueError("Update package exceeds the download size limit")

        chunks = []
        total = 0
        while True:
            chunk = response.read(min(1024 * 1024, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("Update package exceeds the download size limit")
            chunks.append(chunk)

        if expected_length is not None and total != expected_length:
            raise ValueError("Update package download was incomplete")
        return b"".join(chunks)


def _safe_zip_member_parts(name: str) -> tuple[list[str], bool]:
    """Validate a ZIP member as a relative Windows-compatible path."""
    if not isinstance(name, str) or not name or "\x00" in name:
        raise ValueError("Update archive contains an invalid filename")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("//"):
        raise ValueError(f"Unsafe update archive member: {name}")
    drive, _ = ntpath.splitdrive(normalized)
    if drive:
        raise ValueError(f"Unsafe update archive member: {name}")

    is_directory = normalized.endswith("/")
    trimmed = normalized[:-1] if is_directory else normalized
    parts = trimmed.split("/")
    if not trimmed or any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"Unsafe update archive member: {name}")

    for part in parts:
        if (
            part.endswith((" ", "."))
            or any(ord(char) < 32 or char in '<>:"|?*' for char in part)
        ):
            raise ValueError(f"Windows-incompatible update archive member: {name}")
        device_name = part.split(".", 1)[0].rstrip(" .").upper()
        if device_name in _WINDOWS_RESERVED_NAMES:
            raise ValueError(f"Windows-reserved update archive member: {name}")
    return parts, is_directory


def safe_extract_update_zip(
    archive: zipfile.ZipFile,
    destination: str,
    *,
    max_members: int = 50_000,
    max_uncompressed_bytes: int = 2_000_000_000,
) -> None:
    """Extract a release archive while rejecting traversal, links, and collisions."""
    if max_members <= 0 or max_uncompressed_bytes <= 0:
        raise ValueError("Update archive limits must be positive")

    root = os.path.realpath(destination)
    os.makedirs(root, exist_ok=True)
    members = archive.infolist()
    if len(members) > max_members:
        raise ValueError("Update archive contains too many entries")

    declared_total_size = 0
    actual_total_size = 0
    seen_paths: dict[str, str] = {}
    file_paths: set[str] = set()

    for member in members:
        parts, is_directory = _safe_zip_member_parts(member.filename)
        key = "/".join(parts).casefold()
        if key in seen_paths:
            raise ValueError(f"Duplicate update archive member: {member.filename}")

        for index in range(1, len(parts)):
            parent_key = "/".join(parts[:index]).casefold()
            if parent_key in file_paths:
                raise ValueError(f"Update archive file is used as a directory: {member.filename}")

        if not is_directory and any(existing.startswith(key + "/") for existing in seen_paths):
            raise ValueError(f"Update archive directory is used as a file: {member.filename}")

        mode = member.external_attr >> 16
        member_type = stat.S_IFMT(mode)
        if member_type == stat.S_IFLNK:
            raise ValueError(f"Unsafe update archive link: {member.filename}")
        if member_type not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise ValueError(f"Unsupported update archive entry type: {member.filename}")
        if is_directory and member_type not in (0, stat.S_IFDIR):
            raise ValueError(f"Invalid update archive directory: {member.filename}")
        if not is_directory and member_type == stat.S_IFDIR:
            raise ValueError(f"Invalid update archive file: {member.filename}")

        if member.file_size < 0 or member.compress_size < 0:
            raise ValueError(f"Invalid update archive size: {member.filename}")
        declared_total_size += member.file_size
        if declared_total_size > max_uncompressed_bytes:
            raise ValueError("Update archive exceeds the extraction size limit")

        target = os.path.realpath(os.path.join(root, *parts))
        try:
            contained = os.path.commonpath((root, target)) == root
        except ValueError:
            contained = False
        if not contained:
            raise ValueError(f"Update archive member escapes destination: {member.filename}")

        if is_directory:
            if member.file_size != 0:
                raise ValueError(f"Update archive directory contains data: {member.filename}")
            os.makedirs(target, exist_ok=True)
            seen_paths[key] = "directory"
            continue

        os.makedirs(os.path.dirname(target), exist_ok=True)
        extracted_member_size = 0
        with archive.open(member) as source, open(target, "xb") as output:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                extracted_member_size += len(chunk)
                actual_total_size += len(chunk)
                if extracted_member_size > member.file_size:
                    raise ValueError(f"Update archive member exceeds its declared size: {member.filename}")
                if actual_total_size > max_uncompressed_bytes:
                    raise ValueError("Update archive exceeds the extraction size limit")
                output.write(chunk)
        if extracted_member_size != member.file_size:
            raise ValueError(f"Update archive member size does not match its metadata: {member.filename}")
        seen_paths[key] = "file"
        file_paths.add(key)


def verify_sha256_digest(data: bytes, digest: str) -> None:
    """Reject release payloads without a matching GitHub SHA-256 digest."""
    if not isinstance(data, bytes):
        raise TypeError("Update package must be bytes")
    if not isinstance(digest, str) or not digest.startswith("sha256:"):
        raise ValueError("Release does not provide a SHA-256 digest")
    expected = digest.partition(":")[2].lower()
    if len(expected) != 64 or any(char not in "0123456789abcdef" for char in expected):
        raise ValueError("Release SHA-256 digest is malformed")
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("Update package failed SHA-256 verification")


def _powershell_literal(value: str) -> str:
    return "'" + os.fspath(value).replace("'", "''") + "'"


def build_update_script(
    install_dir: str,
    staged_dir: str,
    backup_dir: str,
    old_process_id: int,
    *,
    startup_timeout_seconds: int = 15,
    staging_parent: str | None = None,
) -> str:
    """Build a PowerShell handoff that verifies the replacement before deleting backup."""
    if old_process_id <= 0:
        raise ValueError("Old application process ID must be positive")
    if not 3 <= startup_timeout_seconds <= 60:
        raise ValueError("Update startup timeout must be between 3 and 60 seconds")

    old_dir = _powershell_literal(os.path.abspath(install_dir))
    new_dir = _powershell_literal(os.path.abspath(staged_dir))
    saved_dir = _powershell_literal(os.path.abspath(backup_dir))
    staging_literal = (
        _powershell_literal(os.path.abspath(staging_parent))
        if staging_parent is not None else "$null"
    )
    return f"""$ErrorActionPreference = 'Stop'
$oldProcessId = {old_process_id}
$oldDir = {old_dir}
$newDir = {new_dir}
$backupDir = {saved_dir}
$stagingParent = {staging_literal}
$backupMoved = $false

try {{
    # The inherited working directory may be the folder being replaced.
    # Move out of it before renaming or deleting the old installation.
    Set-Location -LiteralPath (Split-Path -Parent $oldDir)

    while (Get-Process -Id $oldProcessId -ErrorAction SilentlyContinue) {{
        Start-Sleep -Milliseconds 300
    }}

    if (-not (Test-Path -LiteralPath $oldDir -PathType Container)) {{
        throw 'The existing OPOSITE installation was not found.'
    }}
    if (-not (Test-Path -LiteralPath (Join-Path $newDir 'OPOSITE.exe') -PathType Leaf)) {{
        throw 'The staged update does not contain OPOSITE.exe.'
    }}

    Move-Item -LiteralPath $oldDir -Destination $backupDir
    $backupMoved = $true
    Move-Item -LiteralPath $newDir -Destination $oldDir

    $newExe = Join-Path $oldDir 'OPOSITE.exe'
    if (-not (Test-Path -LiteralPath $newExe -PathType Leaf)) {{
        throw 'The replacement OPOSITE.exe is missing.'
    }}

    $newProcess = Start-Process -FilePath $newExe -WorkingDirectory $oldDir -PassThru
    $startupDeadline = [DateTime]::UtcNow.AddSeconds({startup_timeout_seconds})
    $appReady = $false
    while ([DateTime]::UtcNow -lt $startupDeadline) {{
        $newProcess.Refresh()
        if ($newProcess.HasExited) {{
            throw 'The updated OPOSITE process exited during startup.'
        }}
        if ($newProcess.MainWindowTitle -eq 'OPOSITE') {{
            $appReady = $true
            break
        }}
        Start-Sleep -Milliseconds 500
    }}
    if (-not $appReady) {{
        throw 'The updated OPOSITE window did not become ready.'
    }}

    # The new process stayed alive. Retry backup cleanup because Windows
    # scanners may briefly hold freshly moved files open. Never roll back a
    # healthy new install just because stale backup cleanup is delayed.
    $backupDeleted = $false
    $backupCleanupError = $null
    for ($cleanupAttempt = 0; $cleanupAttempt -lt 12; $cleanupAttempt++) {{
        try {{
            if (Test-Path -LiteralPath $backupDir) {{
                Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction Stop
            }}
        }} catch {{
            $backupCleanupError = $_.Exception.Message
        }}
        if (-not (Test-Path -LiteralPath $backupDir)) {{
            $backupDeleted = $true
            break
        }}
        Start-Sleep -Milliseconds 500
    }}
    if (-not $backupDeleted) {{
        $cleanupReport = $backupDir + '.cleanup.txt'
        try {{
            Set-Content -LiteralPath $cleanupReport -Value (
                "OPOSITE updated successfully, but backup cleanup is pending." +
                [Environment]::NewLine + "Backup: $backupDir" +
                [Environment]::NewLine + "Error: $backupCleanupError"
            ) -Encoding UTF8
        }} catch {{}}
    }}
    try {{
        if ($null -ne $stagingParent) {{
            Remove-Item -LiteralPath $stagingParent -Recurse -Force -ErrorAction SilentlyContinue
        }}
    }} catch {{}}
    try {{
        Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
    }} catch {{}}
    exit 0
}} catch {{
    if ($null -ne $newProcess) {{
        try {{
            Stop-Process -Id $newProcess.Id -Force -ErrorAction SilentlyContinue
            Wait-Process -Id $newProcess.Id -Timeout 5 -ErrorAction SilentlyContinue
        }} catch {{}}
    }}
    if ($backupMoved) {{
        try {{
            if (Test-Path -LiteralPath $oldDir) {{
                Remove-Item -LiteralPath $oldDir -Recurse -Force
            }}
            if (Test-Path -LiteralPath $backupDir) {{
                Move-Item -LiteralPath $backupDir -Destination $oldDir
            }}
        }} catch {{}}
    }}
    try {{
        $fallbackExe = Join-Path $oldDir 'OPOSITE.exe'
        if (Test-Path -LiteralPath $fallbackExe -PathType Leaf) {{
            Start-Process -FilePath $fallbackExe -WorkingDirectory $oldDir
        }}
    }} catch {{}}
    try {{
        if ($null -ne $stagingParent) {{
            Remove-Item -LiteralPath $stagingParent -Recurse -Force -ErrorAction SilentlyContinue
        }}
    }} catch {{}}
    try {{
        Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
    }} catch {{}}
    exit 1
}}
"""


_VERSION_TAG_PATTERN = re.compile(r"^v?(\d+(?:\.\d+)*)$")


def is_newer_release(latest_tag: str, current_version: str) -> bool:
    """Return true only when a numeric release tag is newer than the installed build."""
    if not isinstance(latest_tag, str) or not latest_tag or latest_tag == current_version:
        return False

    latest_match = _VERSION_TAG_PATTERN.fullmatch(latest_tag)
    current_match = _VERSION_TAG_PATTERN.fullmatch(current_version or "")
    if latest_match is None:
        return False
    if current_match is None:
        return True

    latest_parts = tuple(int(part) for part in latest_match.group(1).split("."))
    current_parts = tuple(int(part) for part in current_match.group(1).split("."))
    width = max(len(latest_parts), len(current_parts))
    latest_parts += (0,) * (width - len(latest_parts))
    current_parts += (0,) * (width - len(current_parts))
    return latest_parts > current_parts
