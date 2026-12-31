"""Secure download and rollback-safe install helpers for OPOSITE updates."""

import hashlib
import os
import re
import urllib.parse
import urllib.request
from typing import Callable


_RELEASE_REDIRECT_HOSTS = {
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
    "github-releases.githubusercontent.com",
}


def download_release_asset(
    url: str,
    *,
    max_bytes: int = 500_000_000,
    timeout: int = 120,
    progress_callback: Callable[[int, int | None], None] | None = None,
) -> bytes:
    """Download only OPOSITE's HTTPS Windows installer with a strict byte cap."""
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
        or parsed.path.split("/")[1:5] != [
            "zyronclipstudio-blip", "OPOSITE", "releases", "download"
        ]
        or len(parsed.path.split("/")) != 7
        or not parsed.path.split("/")[5]
        or parsed.path.split("/")[5] in (".", "..")
        or parsed.path.split("/")[6] != "OPOSITE-Setup.exe"
        or urllib.parse.unquote(parsed.path) != parsed.path
        or "\\" in parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Update download URL is not the OPOSITE Windows installer")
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
            if progress_callback is not None:
                try:
                    progress_callback(total, expected_length)
                except Exception:
                    # UI progress must never interrupt a verified package download.
                    pass

        if expected_length is not None and total != expected_length:
            raise ValueError("Update package download was incomplete")
        return b"".join(chunks)


def verify_sha256_digest(data: bytes, digest: str) -> None:
    """Reject installer payloads without a matching GitHub SHA-256 digest."""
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
    installer_path: str,
    backup_dir: str,
    old_process_id: int,
    *,
    startup_timeout_seconds: int = 20,
    staging_parent: str | None = None,
) -> str:
    """Run the OPOSITE installer in place and restore a backup on failure."""
    if old_process_id <= 0:
        raise ValueError("Old application process ID must be positive")
    if not 3 <= startup_timeout_seconds <= 60:
        raise ValueError("Update startup timeout must be between 3 and 60 seconds")

    old_dir = _powershell_literal(os.path.abspath(install_dir))
    setup_path = _powershell_literal(os.path.abspath(installer_path))
    saved_dir = _powershell_literal(os.path.abspath(backup_dir))
    staging_literal = (
        _powershell_literal(os.path.abspath(staging_parent))
        if staging_parent is not None else "$null"
    )
    return f"""$ErrorActionPreference = 'Stop'
$oldProcessId = {old_process_id}
$oldDir = {old_dir}
$installerPath = {setup_path}
$backupDir = {saved_dir}
$stagingParent = {staging_literal}
$newProcess = $null
$backupCopyStarted = $false
$backupCreated = $false

try {{
    # Keep PowerShell outside the application directory while Setup replaces files.
    Set-Location -LiteralPath (Split-Path -Parent $oldDir)

    while (Get-Process -Id $oldProcessId -ErrorAction SilentlyContinue) {{
        Start-Sleep -Milliseconds 300
    }}

    if (-not (Test-Path -LiteralPath $oldDir -PathType Container)) {{
        throw 'The existing OPOSITE installation was not found.'
    }}
    if (-not (Test-Path -LiteralPath $installerPath -PathType Leaf)) {{
        throw 'The downloaded OPOSITE installer was not found.'
    }}
    if (Test-Path -LiteralPath $backupDir) {{
        throw 'An update rollback copy already exists. The current installation was left untouched.'
    }}

    # Preserve the complete current installation, including Inno Setup's
    # uninstaller and uninstall metadata, before running the replacement installer.
    $backupCopyStarted = $true
    Copy-Item -LiteralPath $oldDir -Destination $backupDir -Recurse -Force
    if (-not (Test-Path -LiteralPath (Join-Path $backupDir 'OPOSITE.exe') -PathType Leaf)) {{
        throw 'The update rollback copy is incomplete.'
    }}
    $backupCreated = $true

    $setupArguments = '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- ' +
        '/CLOSEAPPLICATIONS /NORESTARTAPPLICATIONS /DIR="' + $oldDir + '"'
    $setupProcess = Start-Process -FilePath $installerPath -ArgumentList $setupArguments -WorkingDirectory (Split-Path -Parent $installerPath) -PassThru -Wait
    if ($setupProcess.ExitCode -ne 0) {{
        throw "OPOSITE Setup returned exit code $($setupProcess.ExitCode)."
    }}

    $newExe = Join-Path $oldDir 'OPOSITE.exe'
    $uninstallerExe = Join-Path $oldDir 'unins000.exe'
    $uninstallerData = Join-Path $oldDir 'unins000.dat'
    if (-not (Test-Path -LiteralPath $newExe -PathType Leaf)) {{
        throw 'The updated OPOSITE executable is missing.'
    }}
    if (-not (Test-Path -LiteralPath $uninstallerExe -PathType Leaf)) {{
        throw 'The OPOSITE uninstaller executable is missing after update.'
    }}
    if (-not (Test-Path -LiteralPath $uninstallerData -PathType Leaf)) {{
        throw 'The OPOSITE uninstaller metadata is missing after update.'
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

    # The new app is running and the installer registration is intact.
    # Retry temporary file locks; never roll back a healthy installation only
    # because the old copy cannot be deleted immediately.
    $backupDeleted = $false
    for ($cleanupAttempt = 0; $cleanupAttempt -lt 12; $cleanupAttempt++) {{
        try {{
            if (Test-Path -LiteralPath $backupDir) {{
                Remove-Item -LiteralPath $backupDir -Recurse -Force -ErrorAction Stop
            }}
        }} catch {{}}
        if (-not (Test-Path -LiteralPath $backupDir)) {{
            $backupDeleted = $true
            break
        }}
        Start-Sleep -Milliseconds 500
    }}
    if (-not $backupDeleted) {{
        try {{
            Set-Content -LiteralPath ($backupDir + '.cleanup.txt') -Value (
                'OPOSITE updated successfully; remove this old backup after closing OPOSITE.' +
                [Environment]::NewLine + $backupDir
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

    if ($backupCopyStarted -and -not $backupCreated -and (Test-Path -LiteralPath $backupDir)) {{
        try {{
            Remove-Item -LiteralPath $backupDir -Recurse -Force
        }} catch {{}}
    }}
    if ($backupCreated -and (Test-Path -LiteralPath $backupDir -PathType Container)) {{
        try {{
            if (Test-Path -LiteralPath $oldDir) {{
                Remove-Item -LiteralPath $oldDir -Recurse -Force
            }}
            Move-Item -LiteralPath $backupDir -Destination $oldDir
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
