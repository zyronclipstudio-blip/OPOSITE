"""Windows WSL2/Kali environment detection and setup helpers.

Setup is explicit: callers must obtain user consent before invoking install_kali().
No shell is used and no existing Linux distribution is removed or modified.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import platform
import shutil
import subprocess
from typing import Callable


@dataclass(frozen=True)
class KaliEnvironment:
    supported: bool
    wsl_available: bool
    kali_installed: bool
    kali_wsl_version: int | None
    summary: str
    detail: str


def _clean_output(value: str) -> str:
    return value.replace("\x00", "").replace("\r", "").strip()


def inspect_environment(
    *,
    system: str | None = None,
    which: Callable[[str], str | None] = shutil.which,
    run: Callable = subprocess.run,
) -> KaliEnvironment:
    """Inspect Windows/WSL/Kali without changing machine state."""
    system = system or platform.system()
    if system != "Windows":
        return KaliEnvironment(False, False, False, None, "Windows required",
                               "The Kali environment manager is available in the OPOSITE Windows app.")

    wsl = which("wsl.exe") or which("wsl")
    if not wsl:
        return KaliEnvironment(True, False, False, None, "WSL is not installed",
                               "Windows Subsystem for Linux is not available on this PC.")

    try:
        result = run([wsl, "--list", "--verbose"], capture_output=True, text=True,
                     timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return KaliEnvironment(True, True, False, None, "Could not inspect WSL", str(exc))

    output = _clean_output((result.stdout or "") + "\n" + (result.stderr or ""))
    if result.returncode != 0:
        return KaliEnvironment(True, True, False, None, "WSL needs attention",
                               output or "WSL returned an error while listing distributions.")

    for line in output.splitlines():
        stripped = line.strip().lstrip("*").strip()
        if stripped.lower().startswith("kali-linux"):
            columns = stripped.split()
            version = None
            for column in reversed(columns):
                if column in {"1", "2"}:
                    version = int(column)
                    break
            installed = True
            summary = "Kali Linux ready" if version == 2 else "Kali Linux needs WSL2"
            detail = ("Kali Linux is installed under WSL2."
                      if version == 2 else
                      "Kali Linux is installed, but it must use WSL2 before OPOSITE can manage tools.")
            return KaliEnvironment(True, True, installed, version, summary, detail)

    return KaliEnvironment(True, True, False, None, "Kali Linux is not installed",
                           "WSL is available, but the Kali Linux distribution is missing.")


def _run_elevated_program(executable: str, args: list[str]) -> subprocess.CompletedProcess:
    """Run a fixed system command through the visible Windows UAC prompt."""
    if platform.system() != "Windows":
        raise OSError("Windows elevation is available only on Windows.")
    import ctypes
    from ctypes import wintypes

    class ShellExecuteInfo(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("fMask", wintypes.DWORD),
            ("hwnd", wintypes.HWND), ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HANDLE),
            ("dwHotKey", wintypes.DWORD), ("hIcon", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    info = ShellExecuteInfo()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = 0x00000040  # SEE_MASK_NOCLOSEPROCESS
    info.lpVerb = "runas"
    info.lpFile = executable
    info.lpParameters = subprocess.list2cmdline(args)
    info.nShow = 1
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(ShellExecuteInfo)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        error = ctypes.get_last_error()
        if error == 1223:
            raise PermissionError("Windows administrator approval was cancelled.")
        raise OSError(error, "Windows could not start the elevated setup command.")
    try:
        wait_result = kernel32.WaitForSingleObject(info.hProcess, 0xFFFFFFFF)
        if wait_result == 0xFFFFFFFF:  # WAIT_FAILED
            raise ctypes.WinError(ctypes.get_last_error())
        exit_code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(exit_code)):
            raise ctypes.WinError(ctypes.get_last_error())
        return subprocess.CompletedProcess([executable, *args], int(exit_code.value), "", "")
    finally:
        kernel32.CloseHandle(info.hProcess)


def _run_elevated_wsl(wsl: str, args: list[str]) -> subprocess.CompletedProcess:
    """Run a fixed WSL command through the visible Windows UAC prompt."""
    return _run_elevated_program(wsl, args)

def install_kali(*, confirmed: bool, system: str | None = None,
                 run: Callable = subprocess.run,
                 which: Callable[[str], str | None] = shutil.which,
                 elevate: Callable | None = None) -> subprocess.CompletedProcess:
    """Install Kali through Microsoft's WSL installer after explicit user consent."""
    if not confirmed:
        raise PermissionError("Kali setup requires explicit user confirmation.")
    if (system or platform.system()) != "Windows":
        raise OSError("Kali setup through WSL is supported only on Windows.")
    wsl = which("wsl.exe") or which("wsl")
    if not wsl:
        dism = which("dism.exe")
        if not dism:
            system_root = os.environ.get("SystemRoot", r"C:\Windows")
            candidate = os.path.join(system_root, "System32", "dism.exe")
            if os.path.isfile(candidate):
                dism = candidate
        if not dism:
            raise FileNotFoundError(
                "Windows could not locate DISM to enable WSL. Check that this is a supported Windows installation."
            )
        # Enable both Microsoft prerequisites in one user-approved setup flow.
        # A restart is required before Windows exposes the WSL command.
        commands = (
            ["/online", "/enable-feature", "/featurename:Microsoft-Windows-Subsystem-Linux", "/all", "/norestart"],
            ["/online", "/enable-feature", "/featurename:VirtualMachinePlatform", "/all", "/norestart"],
        )
        for args in commands:
            result = elevate(dism, args) if elevate is not None else _run_elevated_program(dism, args)
            if result.returncode not in (0, 3010):
                detail = (result.stderr or result.stdout or "").strip()
                raise RuntimeError(detail or f"Windows could not enable a required feature (exit {result.returncode}).")
        return subprocess.CompletedProcess(
            [dism, *commands[-1]], 0,
            "RESTART_REQUIRED: Windows features for WSL2 have been enabled. Restart Windows, reopen OPOSITE, and select Continue setup to install Kali Linux.",
            "",
        )
    state = inspect_environment(system=system, which=which, run=run)
    if state.summary == "WSL needs attention":
        # WSL is present but its platform components are not ready. Let Microsoft's
        # installer repair/install the WSL runtime before attempting Kali.
        command = ["--install", "--no-distribution"]
        result = elevate(wsl, command) if elevate is not None else _run_elevated_wsl(wsl, command)
        if result.returncode not in (0, 3010):
            detail = (result.stderr or result.stdout or "").strip()
            raise RuntimeError(detail or f"Windows could not prepare WSL (exit {result.returncode}).")
        return subprocess.CompletedProcess(
            [wsl, *command], 0,
            "RESTART_REQUIRED: Windows has prepared the WSL2 runtime. Restart Windows, reopen OPOSITE, and select Continue setup to install Kali Linux.",
            "",
        )
    if state.kali_installed and state.kali_wsl_version == 2:
        return subprocess.CompletedProcess(
            [wsl, "--set-version", "kali-linux", "2"], 0,
            "Kali Linux is already configured for WSL2.", "",
        )
    if state.kali_installed and state.kali_wsl_version == 1:
        command = ["--set-version", "kali-linux", "2"]
        if elevate is not None:
            return elevate(wsl, command)
        if (system or platform.system()) == "Windows":
            return _run_elevated_wsl(wsl, command)
        return run([wsl, *command], capture_output=True, text=True, timeout=1800, check=False)
    command = ["--install", "--distribution", "kali-linux", "--no-launch"]
    # WSL installation changes Windows features and may require elevation.
    # Use the visible UAC consent flow on real Windows; tests can inject it.
    if elevate is not None:
        return elevate(wsl, command)
    if platform.system() == "Windows":
        return _run_elevated_wsl(wsl, command)
    return run([wsl, *command], capture_output=True, text=True, timeout=1800, check=False)
