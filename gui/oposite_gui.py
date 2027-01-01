#!/usr/bin/env python3
"""
OPOSITE's own desktop window.

This is a real, standalone app window - not PowerShell wearing a new
color. It runs the exact same engine as cli.py (same parser, same
Guardian safety gate, same registry of real tools) - nothing here is
a mockup or a different code path. The only thing that changes is the
presentation: output goes into a window instead of a console, and
"are you sure?" prompts become dialog boxes instead of blocking on a
console input() call.
"""

import sys
import uuid
import os
import ctypes

# The Windows desktop application always executes scanners on this PC.
os.environ["OPOSITE_LOCAL_ONLY"] = "1"

# The built .exe is compiled with --windowed (no console window), and on
# Windows that means sys.stdout/sys.stderr are literally None - there's
# no console to write to. Plenty of code underneath this GUI (the
# installer, some adapters) still uses plain print() for status
# messages, written back when everything ran in a terminal. Without
# this fix, the first print() call in a background thread (e.g. "Not
# sure where to start?", or installing a missing tool) raises
# AttributeError on a None stdout, the thread dies silently, and
# whatever was happening - a download, an install - just stops with no
# error shown anywhere. This has to happen before any other import
# that might print at import time.
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")

import json
import queue
import difflib
import shutil
import zipfile
import platform
import subprocess
import threading
import urllib.request
import webbrowser
import tkinter as tk
from tkinter import colorchooser, filedialog, messagebox, scrolledtext, ttk

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cli import handle_input  # noqa: E402
from engine.workflows import recommend_next_steps  # noqa: E402
from gui.tools_panel import ToolsPanel, _add_paste_menu  # noqa: E402
from gui import theme  # noqa: E402
from reporting.audit import run_audit  # noqa: E402
from reporting import history as history_mod  # noqa: E402
from reporting.health_score import compute_for_target  # noqa: E402
from guardian import guardian  # noqa: E402

try:
    from gui._version import APP_VERSION  # noqa: E402
except Exception:
    APP_VERSION = "dev"

_LATEST_RELEASE_API = "https://api.github.com/repos/zyronclipstudio-blip/OPOSITE/releases/latest"
_DOWNLOAD_PAGE = "https://oposite-production-390b0051.up.railway.app/download/"

# When packaged with PyInstaller (--onefile), bundled data like the
# icon gets unpacked to a temp folder at sys._MEIPASS, not next to this
# file - fall back to that when present so the icon still loads in the
# built .exe, not just when running from source.
_APP_ROOT = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_ASSETS = os.path.join(_APP_ROOT, "assets")

# --- Theme: black, white and gold (matches the website), terminal-flavored
# but clearly its own app ---
_BG = theme.BG
_PANEL = theme.PANEL
_CARD = theme.CARD
_CARD_BORDER = theme.CARD_BORDER
_CARD_ALT = theme.CARD_ALT
_CARD_HIGHLIGHT = theme.CARD_HIGHLIGHT
_BORDER = theme.BORDER
_GOLD_SOFT = theme.GOLD_SOFT
_FG = theme.FG
_MUTED = theme.MUTED
_GOLD = theme.get_accent()  # brand accent - title, prompt; user-pickable
_ACCENT = _GOLD           # kept as an alias so older references still work
_ACCENT_WARN = theme.WARNING  # amber - warnings, prompts
_ACCENT_ERR = theme.DANGER   # red - errors
_ACCENT_OK = theme.SUCCESS    # green - success only
# Segoe UI (Windows' own clean system sans-serif) for all the actual
# interface chrome - buttons, labels, dialogs, headers - instead of a
# monospace font everywhere, which read as thin/dated. _MONO_FONT is
# kept separately for the few places where monospace genuinely matters:
# the terminal output itself and raw scan results, where columns and
# indentation need to actually line up.
_FONT = ("Segoe UI", 10)
_FONT_BOLD = ("Segoe UI", 10, "bold")
_MONO_FONT = ("Consolas", 11)
_MONO_FONT_BOLD = ("Consolas", 11, "bold")


class OpositeApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("OPOSITE")
        self.root.configure(bg=_BG)
        theme.configure_fonts(self.root)
        self.root.geometry("1000x650")
        self.root.minsize(820, 520)
        self._set_window_icon()
        self.root.after(250, self._enable_dark_titlebar)

        self._build_layout()

        # Work queue so running a real tool (which can take real seconds)
        # never freezes the window - handle_input runs on a worker
        # thread, and its print() output is captured and pushed back
        # onto the Tk main thread through this queue.
        self._work_queue: "queue.Queue[tuple[str, object]]" = queue.Queue()
        self.root.after(80, self._drain_queue)

        # Show the authorized-use notice once, after the window has had a
        # moment to actually appear on screen - never before anything has
        # run, since this needs to be read before the first scan, not after.
        self.root.after(150, self._maybe_show_terms)

        # Quietly check for a newer build in the background. Never blocks
        # startup, and fails silently with no network - this is purely a
        # "let you know" convenience, never load-bearing.
        if APP_VERSION != "dev":
            self.root.after(400, self._check_for_update)

        # Also check plain connectivity - many tools (amass, subfinder,
        # nuclei's templates) need the network, and a silent per-tool
        # failure is confusing. One clear notice up front is better.
        self.root.after(600, self._check_connectivity)

    # How often to re-check, in milliseconds, once the app is open - not
    # just once at launch. Update checks are spaced out since a new
    # release is a rare event; connectivity is checked often enough that
    # the offline banner actually reflects "right now", not "whenever
    # you happened to open the app".
    _UPDATE_RECHECK_MS = 15 * 60 * 1000   # 15 minutes
    _CONNECTIVITY_RECHECK_MS = 60 * 1000  # 1 minute

    def _check_for_update(self):
        thread = threading.Thread(target=self._check_for_update_worker, daemon=True)
        thread.start()
        self.root.after(self._UPDATE_RECHECK_MS, self._check_for_update)

    def _check_for_update_worker(self):
        try:
            req = urllib.request.Request(
                _LATEST_RELEASE_API, headers={"Accept": "application/vnd.github+json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            latest_tag = data.get("tag_name", "")
            download_url = ""
            download_digest = ""
            for asset in data.get("assets", []):
                if asset.get("name") == "OPOSITE-Setup.exe":
                    asset_url = asset.get("browser_download_url")
                    asset_digest = asset.get("digest")
                    download_url = asset_url if isinstance(asset_url, str) else ""
                    download_digest = asset_digest if isinstance(asset_digest, str) else ""
                    break
        except Exception:
            return  # no network, or GitHub unreachable - just skip quietly, next recheck will try again

        from gui.update_manager import is_newer_release
        if is_newer_release(latest_tag, APP_VERSION):
            self.root.after(0, lambda: self._show_update_available(latest_tag, download_url, download_digest))

    def _check_connectivity(self):
        thread = threading.Thread(target=self._check_connectivity_worker, daemon=True)
        thread.start()
        self.root.after(self._CONNECTIVITY_RECHECK_MS, self._check_connectivity)

    def _check_connectivity_worker(self):
        # Was pinging api.github.com here, every 60 seconds, forever -
        # that's 60 requests/hour from this ONE check alone, on top of
        # the update check (every 15 min) and every single GitHub-based
        # tool download, all hitting the same endpoint. GitHub caps
        # unauthenticated requests at 60/hour, so a long test session
        # could exhaust that by itself - and once it did, this check
        # would report "no internet" even with a perfectly good
        # connection, because it couldn't tell "actually offline" apart
        # from "GitHub said slow down". Pointing this at a plain,
        # effectively unlimited host fixes both: it stops contributing
        # to GitHub's rate limit, and it isn't a GitHub problem to
        # confuse with a real connectivity problem anymore.
        try:
            urllib.request.urlopen("https://www.gstatic.com/generate_204", timeout=4)
            online = True
        except urllib.error.HTTPError:
            # Got an actual response from the server - the network path
            # works, whatever the status code says. Only a real
            # connection failure (no response at all) means offline.
            online = True
        except Exception:
            online = False
        # Reflect the current state either way - show the banner the
        # moment you go offline, and take it down the moment you're
        # back, without needing to restart the app to notice.
        if online:
            self.root.after(0, self._hide_offline_notice)
        else:
            self.root.after(0, self._show_offline_notice)

    def _show_offline_notice(self):
        if hasattr(self, "_offline_label") and self._offline_label.winfo_exists():
            return
        self._offline_label = tk.Label(
            self.root,
            text="⚠  No internet connection - tools that need the network "
                 "(amass, subfinder, nuclei, etc.) won't work until you're back online.",
            font=("Segoe UI", 10, "bold"), bg=_ACCENT_WARN, fg="#1a1200",
            padx=14, pady=8, wraplength=1020, justify=tk.LEFT, anchor="w",
        )
        self._offline_label.pack(side=tk.TOP, fill=tk.X, after=self._header)

    def _hide_offline_notice(self):
        if hasattr(self, "_offline_label") and self._offline_label.winfo_exists():
            self._offline_label.destroy()

    def _show_update_available(self, latest_tag: str, download_url: str = "", download_digest: str = ""):
        """Place a branded update action in the main workspace header."""
        if hasattr(self, "_update_btn") and self._update_btn.winfo_exists():
            return
        can_self_update = (
            isinstance(download_url, str) and bool(download_url)
            and isinstance(download_digest, str)
            and download_digest.startswith("sha256:")
            and len(download_digest) == 71
            and getattr(sys, "frozen", False)
        )
        host = getattr(self, "_header_actions", None) or self.root
        self._update_btn = tk.Button(
            host,
            text="↻  UPDATE READY" if can_self_update else "↗  GET UPDATE",
            font=("Segoe UI", 9, "bold"),
            bg=_GOLD, fg="#17140b",
            activebackground=theme.GOLD_SOFT, activeforeground="#17140b",
            relief=tk.FLAT, bd=0, padx=13, pady=7, cursor="hand2",
            command=lambda: self._open_update_center(
                latest_tag, download_url, download_digest, can_self_update,
            ),
        )
        self._update_btn.pack(side=tk.RIGHT, padx=(8, 2), pady=5)

    def _open_update_center(
        self, latest_tag: str, download_url: str, download_digest: str,
        can_self_update: bool,
    ):
        """Display the update stages and only claim progress the downloader reports."""
        existing = getattr(self, "_update_dialog", None)
        if existing is not None:
            try:
                if existing.winfo_exists():
                    existing.lift()
                    existing.focus_force()
                    return
            except tk.TclError:
                pass

        win = tk.Toplevel(self.root)
        self._update_dialog = win
        win.title("OPOSITE Update Center")
        win.configure(bg=_BG)
        win.geometry("760x500")
        win.minsize(650, 440)
        win.transient(self.root)
        win.bind("<Escape>", lambda _event: self._close_update_center(win))
        win.protocol("WM_DELETE_WINDOW", lambda: self._close_update_center(win))
        self._enable_dark_titlebar(win)

        page = tk.Frame(win, bg=_BG, padx=24, pady=20)
        page.pack(fill=tk.BOTH, expand=True)

        hero = tk.Frame(
            page, bg=_CARD, highlightbackground=_CARD_BORDER,
            highlightthickness=1, padx=22, pady=18,
        )
        hero.pack(fill=tk.X, pady=(0, 14))
        tk.Label(
            hero, text="OPOSITE  /  UPDATE CENTER", bg=_CARD,
            fg=_GOLD_SOFT, font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", pady=(0, 6))
        tk.Label(
            hero, text="A new version is ready.", bg=_CARD, fg=_FG,
            font=("Segoe UI", 21, "bold"),
        ).pack(anchor="w")
        tk.Label(
            hero, text=f"Version {latest_tag}  ·  Official OPOSITE release",
            bg=_CARD, fg=_MUTED, font=theme.UI_FONT,
        ).pack(anchor="w", pady=(5, 0))

        stages = tk.Frame(page, bg=_BG)
        stages.pack(fill=tk.X, pady=(0, 14))
        for column in range(4):
            stages.grid_columnconfigure(column, weight=1, uniform="update-stages")
        stage_labels = []
        for column, label in enumerate(("DOWNLOAD", "VERIFY", "INSTALL", "RESTART")):
            stage = tk.Frame(
                stages, bg=_CARD, highlightbackground=_CARD_BORDER,
                highlightthickness=1, padx=8, pady=10,
            )
            stage.grid(
                row=0, column=column, sticky="nsew",
                padx=(0 if column == 0 else 5, 5 if column < 3 else 0),
            )
            label_widget = tk.Label(
                stage, text=f"0{column + 1}  ·  {label}",
                bg=_CARD, fg=_MUTED, font=("Segoe UI", 8, "bold"),
                anchor="center",
            )
            label_widget.pack(fill=tk.X)
            stage_labels.append(label_widget)

        progress_card = tk.Frame(
            page, bg=_CARD, highlightbackground=_CARD_BORDER,
            highlightthickness=1, padx=18, pady=15,
        )
        progress_card.pack(fill=tk.BOTH, expand=True)
        status_title = tk.Label(
            progress_card, text="Ready to update", bg=_CARD, fg=_FG,
            font=("Segoe UI", 12, "bold"), anchor="w",
        )
        status_title.pack(fill=tk.X)
        status_detail = tk.Label(
            progress_card,
            text=(
                "The official installer will be downloaded and its SHA-256 digest "
                "verified before the existing installation is changed."
            ),
            bg=_CARD, fg=_MUTED, font=theme.UI_FONT,
            justify=tk.LEFT, anchor="w", wraplength=650,
        )
        status_detail.pack(fill=tk.X, pady=(5, 14))
        progress_canvas = tk.Canvas(
            progress_card, height=8, bg=_CARD_ALT,
            highlightthickness=0, bd=0,
        )
        progress_canvas.pack(fill=tk.X)
        progress_caption = tk.Label(
            progress_card, text="WAITING TO START",
            bg=_CARD, fg=_MUTED, font=("Segoe UI", 8, "bold"),
            anchor="w",
        )
        progress_caption.pack(fill=tk.X, pady=(9, 0))

        actions = tk.Frame(page, bg=_BG)
        actions.pack(fill=tk.X, pady=(14, 0))
        action_button = tk.Button(
            actions,
            text="Download and verify update" if can_self_update else "Open official download page",
            bg=_GOLD, fg="#17140b", activebackground=theme.GOLD_SOFT,
            relief=tk.FLAT, bd=0, padx=16, pady=9,
            font=("Segoe UI", 9, "bold"), cursor="hand2",
        )
        action_button.pack(side=tk.RIGHT)
        close_button = tk.Button(
            actions, text="Not now", bg=_CARD_ALT, fg=_FG,
            activebackground=_CARD_HIGHLIGHT, activeforeground=_FG,
            relief=tk.FLAT, bd=0, padx=14, pady=9,
            font=theme.UI_FONT_BOLD, cursor="hand2",
            command=lambda: self._close_update_center(win),
        )
        close_button.pack(side=tk.RIGHT, padx=(0, 8))

        win._step_labels = stage_labels
        win._status_title = status_title
        win._status_detail = status_detail
        win._progress_canvas = progress_canvas
        win._progress_caption = progress_caption
        win._action_button = action_button
        win._close_button = close_button
        win._pending_update = None
        win._download_started = False
        win._download_active = False
        win._cancelled = False

        if can_self_update:
            action_button.configure(
                command=lambda: self._begin_update_download(
                    win, download_url, latest_tag, download_digest,
                )
            )
        else:
            action_button.configure(command=lambda: webbrowser.open(_DOWNLOAD_PAGE))
            progress_caption.configure(text="MANUAL INSTALLATION")
            status_detail.configure(
                text=(
                    "Automatic installation is not available in this build. "
                    "Open the official OPOSITE download page to get the Windows installer."
                )
            )

    def _set_update_stage(self, win, active_index: int, title: str, detail: str):
        if not win.winfo_exists():
            return
        names = ("DOWNLOAD", "VERIFY", "INSTALL", "RESTART")
        for index, label in enumerate(win._step_labels):
            if index < active_index:
                marker, color = "✓", theme.SUCCESS
            elif index == active_index:
                marker, color = "●", _GOLD
            else:
                marker, color = "○", _MUTED
            label.configure(text=f"{marker}  {names[index]}", fg=color)
        win._status_title.configure(text=title)
        win._status_detail.configure(text=detail)

    def _render_update_progress(self, win, percent: float):
        if not win.winfo_exists():
            return
        canvas = win._progress_canvas
        width = max(0, canvas.winfo_width())
        canvas.delete("all")
        canvas.create_rectangle(0, 0, width, 8, fill=_CARD_ALT, outline="")
        amount = max(0.0, min(100.0, float(percent)))
        fill_width = max(0, min(width, int(width * amount / 100.0)))
        if fill_width:
            canvas.create_rectangle(0, 0, fill_width, 8, fill=_GOLD, outline="")

    def _queue_update_download_progress(self, win, received: int, total: int | None):
        received = max(0, int(received))
        if total and total > 0:
            percent = min(100.0, received * 100.0 / total)
            caption = f"DOWNLOADING  ·  {percent:.0f}%"
            detail = f"{received / 1048576:.1f} MB of {total / 1048576:.1f} MB received."
        else:
            percent = 0.0
            caption = "DOWNLOADING  ·  SIZE NOT PROVIDED"
            detail = f"{received / 1048576:.1f} MB received."
        try:
            self.root.after(
                0,
                lambda p=percent, c=caption, d=detail: self._apply_update_download_progress(
                    win, p, c, d,
                ),
            )
        except Exception:
            pass

    def _apply_update_download_progress(self, win, percent: float, caption: str, detail: str):
        if not win.winfo_exists():
            return
        self._render_update_progress(win, percent)
        win._progress_caption.configure(text=caption)
        win._status_detail.configure(text=detail)

    def _begin_update_download(self, win, download_url: str, latest_tag: str, download_digest: str):
        if not win.winfo_exists() or win._download_started:
            return
        win._download_started = True
        win._download_active = True
        win._action_button.configure(state=tk.DISABLED, text="Downloading installer...")
        win._close_button.configure(state=tk.DISABLED)
        self._set_update_stage(
            win, 0, "Downloading the official installer",
            "Downloading from the OPOSITE GitHub release. Progress reflects bytes actually received.",
        )
        win._progress_caption.configure(text="CONNECTING TO OFFICIAL RELEASE")
        win.after(80, lambda: self._render_update_progress(win, 0))
        threading.Thread(
            target=self._prepare_update_worker,
            args=(win, download_url, latest_tag, download_digest),
            daemon=True,
        ).start()

    def _prepare_update_worker(self, win, download_url: str, latest_tag: str, download_digest: str):
        update_workspace = None
        script_path = None
        handoff_started = False
        try:
            current_exe = sys.executable
            exe_dir = os.path.dirname(current_exe)
            parent_dir = os.path.dirname(exe_dir)
            token = uuid.uuid4().hex
            update_workspace = os.path.join(parent_dir, f".oposite-update-{token}")
            installer_path = os.path.join(update_workspace, "OPOSITE-Setup.exe")
            script_path = os.path.join(parent_dir, f"oposite_apply_update_{token}.ps1")
            backup_dir = exe_dir + f".oposite-backup-{token}"
            os.makedirs(update_workspace, exist_ok=False)

            from gui.update_manager import (
                build_update_script,
                download_release_asset,
                verify_sha256_digest,
            )

            data = download_release_asset(
                download_url,
                progress_callback=lambda received, total: self._queue_update_download_progress(
                    win, received, total,
                ),
            )
            if len(data) < 1_000_000:
                raise ValueError("Downloaded OPOSITE installer is too small to be valid.")

            self.root.after(
                0,
                lambda: self._set_update_stage(
                    win, 1, "Verifying the installer",
                    "The download is complete. Checking the release SHA-256 digest before touching the installation.",
                ),
            )
            verify_sha256_digest(data, download_digest)

            with open(installer_path, "xb") as installer_file:
                installer_file.write(data)

            self.root.after(
                0,
                lambda: self._set_update_stage(
                    win, 2, "Preparing the installation",
                    "The package is verified. Preparing a handoff that preserves the current installation for rollback.",
                ),
            )
            script_contents = build_update_script(
                exe_dir, installer_path, backup_dir, os.getpid(),
                staging_parent=update_workspace,
            )
            with open(script_path, "w", encoding="utf-8-sig") as script_file:
                script_file.write(script_contents)

            pending = {
                "workspace": update_workspace,
                "installer": installer_path,
                "script": script_path,
                "version": latest_tag,
            }
            self.root.after(0, lambda state=pending: self._update_prepared(win, state))
            handoff_started = True
        except Exception as error:
            if not handoff_started:
                if update_workspace and os.path.isdir(update_workspace):
                    shutil.rmtree(update_workspace, ignore_errors=True)
                if script_path and os.path.isfile(script_path):
                    try:
                        os.remove(script_path)
                    except OSError:
                        pass
            try:
                self.root.after(0, lambda failure=error: self._update_failed(win, failure))
            except Exception:
                pass

    def _update_prepared(self, win, pending: dict):
        if not win.winfo_exists():
            self._cleanup_prepared_update(pending)
            return
        win._pending_update = pending
        win._download_active = False
        self._render_update_progress(win, 100)
        win._progress_caption.configure(text="PACKAGE DOWNLOADED AND VERIFIED")
        self._set_update_stage(
            win, 2, "Update verified. Ready to install.",
            "The installer passed SHA-256 verification. Continue when ready. OPOSITE will close, keep a rollback copy, install the new version, and reopen automatically.",
        )
        win._action_button.configure(
            state=tk.NORMAL, text="Install and restart OPOSITE",
            command=lambda: self._apply_prepared_update(win),
        )
        win._close_button.configure(state=tk.NORMAL, text="Not now")

    def _cleanup_prepared_update(self, pending: dict):
        workspace = pending.get("workspace")
        script = pending.get("script")
        if workspace and os.path.isdir(workspace):
            shutil.rmtree(workspace, ignore_errors=True)
        if script and os.path.isfile(script):
            try:
                os.remove(script)
            except OSError:
                pass

    def _apply_prepared_update(self, win):
        pending = getattr(win, "_pending_update", None)
        if not pending or not win.winfo_exists():
            return
        try:
            script_path = pending["script"]
            startupinfo = None
            if hasattr(subprocess, "STARTUPINFO"):
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                startupinfo.wShowWindow = 0
            subprocess.Popen(
                [
                    "powershell.exe", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
                    "-File", script_path,
                ],
                creationflags=(
                    getattr(subprocess, "CREATE_NO_WINDOW", 0)
                    | getattr(subprocess, "DETACHED_PROCESS", 0)
                ),
                startupinfo=startupinfo,
                close_fds=True,
            )
        except Exception as error:
            self._update_failed(win, error)
            return

        win._pending_update = None
        win._action_button.configure(state=tk.DISABLED, text="Restarting OPOSITE...")
        win._close_button.configure(state=tk.DISABLED)
        self._set_update_stage(
            win, 3, "Preparing to restart OPOSITE",
            "The installer is taking over. The app will close now and reopen automatically after the new installation passes its startup check.",
        )
        win._progress_caption.configure(text="HANDING OFF TO WINDOWS INSTALLER")
        self._render_update_progress(win, 100)
        self.root.after(1100, self.root.destroy)

    def _update_failed(self, win, error: Exception):
        if not win.winfo_exists():
            return
        win._download_active = False
        pending = getattr(win, "_pending_update", None)
        if pending:
            self._cleanup_prepared_update(pending)
            win._pending_update = None
        win._status_title.configure(text="The update could not be prepared", fg=theme.DANGER)
        win._status_detail.configure(
            text=(
                f"{error}\n\nYour current installation has not been replaced. "
                "You can use the official download page instead."
            )
        )
        win._progress_caption.configure(text="UPDATE NOT INSTALLED")
        win._action_button.configure(
            state=tk.NORMAL, text="Open official download page",
            command=lambda: webbrowser.open(_DOWNLOAD_PAGE),
        )
        win._close_button.configure(state=tk.NORMAL, text="Close")

    def _close_update_center(self, win):
        if not win.winfo_exists():
            return
        if getattr(win, "_download_active", False):
            return
        pending = getattr(win, "_pending_update", None)
        if pending:
            self._cleanup_prepared_update(pending)
            win._pending_update = None
        win.destroy()
        if getattr(self, "_update_dialog", None) is win:
            self._update_dialog = None

    def _terms_marker_path(self) -> str:
        home = os.path.expanduser("~")
        folder = os.path.join(home, ".oposite")
        os.makedirs(folder, exist_ok=True)
        return os.path.join(folder, "accepted_terms")

    def _maybe_show_terms(self):
        marker = self._terms_marker_path()
        if os.path.exists(marker):
            return
        accepted = messagebox.askokcancel(
            "OPOSITE - authorized use only",
            "OPOSITE runs real security tools: real port scans, real injection tests, "
            "real credential checks.\n\n"
            "Only point it at systems you own, or ones you have explicit written "
            "permission to test - a signed scope, a bug bounty program's published "
            "rules, or your employer's sign-off. Scanning or attacking anything else "
            "without authorization is illegal in most countries, even when you mean "
            "no harm.\n\n"
            "Active or intrusive checks require a separate confirmation before they run. "
            "Target-based checks must stay within your authorized scope and desktop activity "
            "is written to a local audit log - but that is there to help you stay inside your scope, "
            "not to make unauthorized use acceptable.\n\n"
            "Click OK to confirm you understand, or Cancel to close OPOSITE.",
        )
        if accepted:
            try:
                with open(marker, "w", encoding="utf-8") as fh:
                    fh.write("accepted\n")
            except Exception:
                pass  # worst case, the notice shows again next launch
        else:
            self.root.quit()

    def _enable_dark_titlebar(self, window=None):
        """Ask Windows 10/11 to use dark native title-bar chrome."""
        if os.name != "nt":
            return
        target = window or self.root
        try:
            target.update_idletasks()
            widget_handle = ctypes.c_void_p(target.winfo_id())
            # Tk exposes a widget HWND; DWM needs the actual top-level window.
            get_ancestor = ctypes.windll.user32.GetAncestor
            get_ancestor.argtypes = (ctypes.c_void_p, ctypes.c_uint)
            get_ancestor.restype = ctypes.c_void_p
            hwnd = get_ancestor(widget_handle, ctypes.c_uint(2)) or widget_handle
            value = ctypes.c_int(1)
            set_attribute = ctypes.windll.dwmapi.DwmSetWindowAttribute
            set_attribute.argtypes = (
                ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint,
            )
            set_attribute.restype = ctypes.c_long
            # Windows 11 uses attribute 20; older supported Windows 10
            # builds exposed the same setting as attribute 19.
            for attribute in (20, 19):
                result = set_attribute(
                    hwnd, ctypes.c_uint(attribute),
                    ctypes.byref(value), ctypes.sizeof(value),
                )
                if result == 0:
                    break
            target.update_idletasks()
        except Exception:
            # Native chrome is cosmetic; never block startup if unavailable.
            pass

    def _set_window_icon(self):
        # PNG works for iconphoto on Linux/macOS/Windows alike; the
        # packaged .exe additionally gets assets/icon.ico baked in at
        # build time (see build_exe.ps1 / the GitHub Actions workflow).
        try:
            icon_path = os.path.join(_ASSETS, "logo_192.png")
            if os.path.exists(icon_path):
                self._icon_img = tk.PhotoImage(file=icon_path)
                self.root.iconphoto(True, self._icon_img)
            ico_path = os.path.join(_ASSETS, "icon.ico")
            if os.name == "nt" and os.path.exists(ico_path):
                self.root.iconbitmap(default=ico_path)
        except Exception:
            pass  # cosmetic only - never block the app over a missing icon

    def _build_layout(self):
        # Keep execution and Guardian as the authority. Local agents only run
        # registered diagnostics and report their results in the workspace.
        from gui.workspace import DesktopWorkspace
        from engine.agent_checks import create_local_agent_center

        self.agent_center = create_local_agent_center()
        self._workspace = DesktopWorkspace(self)
        self.root.protocol("WM_DELETE_WINDOW", self._close_application)
        _add_paste_menu(self.entry)

    def _close_application(self):
        self.agent_center.shutdown(wait=False)
        self.root.destroy()


    def _write(self, text: str, tag: str = None):
        self.output.configure(state=tk.NORMAL)
        if tag:
            self.output.insert(tk.END, text + "\n", tag)
        else:
            self.output.insert(tk.END, text + "\n")
        self.output.see(tk.END)
        self.output.configure(state=tk.DISABLED)

    def _show_recommendations(self, recommendations):
        """Render result-aware next steps as one-click desktop actions."""
        frame = getattr(self, "_recommendation_frame", None)
        if frame is None:
            return
        for child in frame.winfo_children():
            child.destroy()
        frame.pack_forget()
        if not recommendations:
            return

        tk.Label(
            frame, text="SUGGESTED NEXT STEPS", bg=_PANEL, fg=_GOLD,
            font=("Segoe UI", 9, "bold"), anchor="w",
        ).pack(fill=tk.X, padx=12, pady=(9, 3))

        for action in recommendations[:3]:
            card = tk.Frame(frame, bg=_CARD_ALT, padx=10, pady=7)
            card.pack(fill=tk.X, padx=8, pady=3)
            tk.Label(
                card, text=action.title, bg=_CARD_ALT, fg=_FG,
                font=("Segoe UI", 10, "bold"), anchor="w",
            ).pack(fill=tk.X)
            row = tk.Frame(card, bg=_CARD_ALT)
            row.pack(fill=tk.X, pady=(2, 0))
            tk.Label(
                row, text=action.reason, bg=_CARD_ALT, fg=_MUTED,
                font=("Segoe UI", 9), justify=tk.LEFT, anchor="w",
                wraplength=650,
            ).pack(side=tk.LEFT, fill=tk.X, expand=True)
            tk.Button(
                row, text="Run next step  ›", font=("Segoe UI", 9, "bold"),
                bg=_GOLD, fg="#171308", activebackground="#ecd18a",
                relief=tk.FLAT, cursor="hand2", padx=10,
                command=lambda command=action.command: self._run_suggested_command(command),
            ).pack(side=tk.RIGHT, padx=(10, 0))
        frame.pack(side=tk.BOTTOM, fill=tk.X, padx=10, pady=(0, 10))

    def _run_suggested_command(self, command: str):
        """Launch a recommendation through the normal parser and Guardian gates."""
        if getattr(self, "_busy", False):
            return
        self.entry.delete(0, tk.END)
        self.entry.insert(0, command)
        self._on_submit()

    # --- confirm callbacks, run on the worker thread, answered via a
    # real dialog box on the Tk main thread, blocking the worker until
    # the person actually answers ---
    def _confirm_dialog(self, message: str) -> bool:
        result_box = {}
        done = threading.Event()

        def ask():
            result_box["answer"] = messagebox.askyesno("OPOSITE - confirm", message)
            done.set()

        self.root.after(0, ask)
        done.wait()
        return result_box.get("answer", False)

    # --- "something is actually happening" indicator, since some scans
    # (amass, nikto, a full audit bundle) can genuinely take minutes and
    # a frozen-looking window makes people think it crashed ---
    def _set_busy(self, running: bool, label: str = "Running"):
        self._busy = running
        if running:
            self._busy_label = label
            self._busy_dots = 0
            # The command entry now lives in its own bottom bar, outside
            # the terminal pane. Keep the busy indicator in the terminal's
            # grid instead of trying to pack it beside that external frame.
            self.status_label.grid()
            self._animate_busy()
        else:
            self.status_label.grid_remove()

    def _animate_busy(self):
        if not getattr(self, "_busy", False):
            return
        self._busy_dots = (self._busy_dots + 1) % 4
        self.status_var.set(f"● {self._busy_label}" + "." * self._busy_dots)
        self.root.after(450, self._animate_busy)

    def _confirm_callback(self, intent) -> bool:
        from guardian.guardian import confirm_message
        return self._confirm_dialog(confirm_message(intent))

    def _confirm_install_callback(self, prompt_text: str) -> bool:
        return self._confirm_dialog(prompt_text.strip())

    def _add_exit_controls(self, win: tk.Toplevel):
        """
        Every secondary window gets the same three ways out: Escape,
        Alt+Left (a familiar "go back" shortcut), and a visible arrow
        button in the corner - not everyone thinks to try a keyboard
        shortcut on a window that doesn't show one.
        """
        win.after(250, lambda target=win: self._enable_dark_titlebar(target))
        win.bind("<Escape>", lambda _e: win.destroy())
        win.bind("<Alt-Left>", lambda _e: win.destroy())
        back_btn = tk.Button(
            win, text="←", font=("Segoe UI", 12, "bold"),
            bg=_PANEL, fg=_GOLD, activebackground=theme.CARD_HIGHLIGHT,
            activeforeground=_GOLD, relief=tk.FLAT, bd=0,
            width=2, command=win.destroy,
        )
        back_btn.place(x=6, y=6)

    def _open_kali_setup(self):
        """Show and manage the local Kali Linux environment used for installs."""
        from engine.kali_environment import inspect_environment, install_kali

        page = self.workspace.show_section(
            "Kali Linux setup",
            "OPOSITE prepares the local Linux environment used to install your tools.",
        )
        card = tk.Frame(
            page, bg=_CARD, highlightbackground=_CARD_BORDER,
            highlightthickness=1, padx=18, pady=16,
        )
        card.pack(fill=tk.X, anchor="n")
        tk.Label(
            card, text="LOCAL ENVIRONMENT", bg=_CARD, fg=_GOLD,
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w")
        status_var = tk.StringVar(value="Checking Windows and WSL…")
        tk.Label(
            card, textvariable=status_var, bg=_CARD, fg=_FG,
            font=("Segoe UI", 14, "bold"), anchor="w",
        ).pack(fill=tk.X, pady=(10, 4))
        detail_var = tk.StringVar(value="")
        tk.Label(
            card, textvariable=detail_var, bg=_CARD, fg=_MUTED,
            font=_FONT, justify=tk.LEFT, anchor="w", wraplength=650,
        ).pack(fill=tk.X, pady=(0, 14))

        actions = tk.Frame(card, bg=_CARD)
        actions.pack(fill=tk.X)
        install_button = tk.Button(
            actions, text="Set up Kali Linux", font=_FONT_BOLD,
            bg=_GOLD, fg="#171308", activebackground="#ecd18a",
            relief=tk.FLAT, bd=0, padx=16, pady=9, cursor="hand2",
        )
        install_button.pack(side=tk.LEFT)
        launch_button = tk.Button(
            actions, text="Open Kali Linux", font=_FONT_BOLD,
            bg=_CARD_ALT, fg=_GOLD, activebackground=_CARD_HIGHLIGHT,
            relief=tk.FLAT, bd=0, padx=14, pady=9, cursor="hand2",
            state=tk.DISABLED,
        )
        launch_button.pack(side=tk.LEFT, padx=(8, 0))

        def refresh():
            state = inspect_environment()
            status_var.set(state.summary)
            detail_var.set(state.detail)
            if not state.supported:
                install_button.configure(state=tk.DISABLED, text="Windows required")
                launch_button.configure(state=tk.DISABLED)
            elif state.kali_installed and state.kali_wsl_version == 2:
                install_button.configure(state=tk.DISABLED, text="Kali installed")
                launch_button.configure(state=tk.NORMAL)
                detail_var.set(
                    state.detail + " Open Kali Linux once if it still needs its first-run username and password."
                )
            else:
                install_button.configure(state=tk.NORMAL, text="Set up Kali Linux")
                launch_button.configure(state=tk.DISABLED)

        def setup():
            if not messagebox.askyesno(
                "Set up Kali Linux",
                "OPOSITE will ask Windows to install or configure WSL and the Kali Linux distribution. "
                "This downloads Linux components, uses disk space, and may require administrator approval "
                "or a Windows restart. Existing Linux distributions will not be removed. Continue?",
                parent=self.root,
            ):
                return
            install_button.configure(state=tk.DISABLED, text="Setting up…")
            status_var.set("Preparing Kali Linux…")
            detail_var.set("Windows is handling the installation. This can take several minutes.")
            def worker():
                try:
                    result = install_kali(confirmed=True)
                    output = (result.stdout or "") + "\n" + (result.stderr or "")
                    if result.returncode != 0:
                        raise RuntimeError(output.strip() or f"WSL installer exited with code {result.returncode}.")
                    if output.startswith("RESTART_REQUIRED:"):
                        message = output.split(":", 1)[1].strip()
                        self.root.after(0, lambda: status_var.set("Restart Windows to continue"))
                        self.root.after(0, lambda msg=message: detail_var.set(msg))
                        self.root.after(0, lambda: install_button.configure(state=tk.NORMAL, text="Continue setup"))
                        return
                    message = "Windows finished the Kali installation request. A restart may be required."
                    self.root.after(0, lambda: detail_var.set(message))
                    self.root.after(0, refresh)
                except Exception as exc:
                    message = str(exc)
                    self.root.after(0, lambda msg=message: status_var.set("Setup needs attention"))
                    self.root.after(0, lambda msg=message: detail_var.set(msg))
                    self.root.after(0, lambda: install_button.configure(state=tk.NORMAL, text="Try setup again"))
            threading.Thread(target=worker, daemon=True).start()

        def open_kali():
            if not messagebox.askokcancel(
                "Open Kali Linux",
                "A Kali terminal will open. If this is the first launch, create your Linux username and password there. "
                "OPOSITE does not see or store that password.",
                parent=self.root,
            ):
                return
            try:
                process = subprocess.Popen(
                    ["wsl.exe", "--distribution", "kali-linux"],
                    creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
                )
            except OSError as exc:
                messagebox.showerror("Could not open Kali Linux", str(exc), parent=self.root)
                return
            status_var.set("Kali Linux console opened")
            detail_var.set("Complete any first-run account setup in the terminal, then close it and return to OPOSITE.")
            launch_button.configure(state=tk.DISABLED, text="Kali is open")

            def wait_for_exit():
                process.wait()
                try:
                    self.root.after(0, refresh)
                except tk.TclError:
                    pass

            threading.Thread(target=wait_for_exit, daemon=True).start()

        install_button.configure(command=setup)
        launch_button.configure(command=open_kali)
        refresh()

    def _open_tools_panel(self):
        # Tools now lives in the same editor workspace as Scope, History,
        # Dashboard, and Settings. Execution still routes through the
        # existing Guardian-aware callbacks below.
        host = self.workspace.show_section(
            "Tools catalogue",
            "Browse, install, and run tools through OPOSITE's existing safety gates.",
        )
        self._tools_panel = ToolsPanel(
            host, self._confirm_install_callback, self._confirm_callback,
            log_fn=self._log_from_tools_panel,
            run_command_fn=self._run_suggested_command,
            active_target_fn=lambda: getattr(self, "active_target", None),
            on_target_activated=self._set_active_target,
        )
        self._tools_panel.pack(fill=tk.BOTH, expand=True)

    def _set_active_target(self, target: str):
        """Remember only a target that remains in Guardian's authorized scope."""
        try:
            if isinstance(target, str) and target in guardian.load_scope():
                self.active_target = target
                self._refresh_active_target_status(target)
        except Exception:
            pass  # display state must never affect Guardian or tool execution

    def _refresh_active_target_status(self, target: str | None):
        """Update the visible active-target label without changing Guardian scope."""
        status_var = getattr(self, "_active_target_status_var", None)
        if status_var is not None:
            status_var.set(f"ACTIVE TARGET: {target or 'none'}")

    def _log_from_tools_panel(self, text: str):
        # Tools panel runs its scans on its own worker thread, so this
        # can be called from off the main thread - hop onto the main
        # thread the same way the terminal's own output already does,
        # instead of touching the Text widget directly from elsewhere.
        self.root.after(0, lambda: self._write(text))

    def _open_audit_wizard(self):
        # Like a mechanic reaching for the right tool for the job instead
        # of guessing - this asks two quick questions, then runs a
        # sensible, pre-ordered bundle of tools for the target, instead
        # of making someone pick blind from the full tools list.
        # Reuse the existing window instead of stacking a new modal one
        # on top - a second grab_set() window on top of the first made
        # BOTH unresponsive, which is what looked like "dead buttons".
        existing = getattr(self, "_wizard_win", None)
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return
        win = tk.Toplevel(self.root)
        self._wizard_win = win
        win.title("OPOSITE - not sure where to start?")
        win.configure(bg=_PANEL)
        win.geometry("520x380")
        win.transient(self.root)
        self._add_exit_controls(win)
        win.grab_set()

        tk.Label(
            win, text="What are you checking?", bg=_PANEL, fg=_FG,
            font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(16, 4))
        tk.Label(
            win, text="A domain or URL you own or have permission to test.",
            bg=_PANEL, fg=_MUTED, font=("Segoe UI", 9), anchor="w",
        ).pack(fill=tk.X, padx=16)

        recents = theme.get_recent_targets()
        target_entry = tk.Entry(
            win, bg="#0a0a08", fg=_FG, insertbackground=_FG,
            font=_FONT, borderwidth=0, highlightthickness=1,
            highlightbackground=_CARD_HIGHLIGHT, highlightcolor=_GOLD,
        )
        if recents:
            target_entry.insert(0, recents[0])
        target_entry.pack(fill=tk.X, padx=16, pady=(8, 16), ipady=6)
        target_entry.focus_set()
        target_entry.select_range(0, tk.END)
        _add_paste_menu(target_entry)

        tk.Label(
            win, text="What kind of site is this? (optional - just a hint, "
                 "doesn't change what runs)",
            bg=_PANEL, fg=_MUTED, font=("Segoe UI", 9), anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(4, 2))
        kind_var = tk.StringVar(value="Not sure")
        kind_menu = tk.OptionMenu(win, kind_var, "Not sure", "WordPress", "An API", "Plain website")
        kind_menu.configure(bg=_PANEL, fg=_FG, highlightthickness=0, font=("Segoe UI", 9))
        kind_menu.pack(fill=tk.X, padx=16, pady=(0, 10))
        kind_hint_label = tk.Label(
            win, text="", bg=_PANEL, fg=_MUTED,
            font=("Segoe UI", 9), wraplength=480, justify=tk.LEFT, anchor="w",
        )
        kind_hint_label.pack(fill=tk.X, padx=16)

        _KIND_HINTS = {
            "WordPress": "Worth also running the WordPress-specific scan "
                         "first - it checks plugin/theme issues a general "
                         "scan can miss.",
            "An API": "Consider the API scan tool too - a general web scan "
                      "doesn't exercise API endpoints the same way.",
            "Plain website": "The standard bundle below already covers this well.",
        }

        def update_kind_hint(*_args):
            kind_hint_label.configure(text=_KIND_HINTS.get(kind_var.get(), ""))

        kind_var.trace_add("write", update_kind_hint)

        tk.Label(
            win, text="How deep?", bg=_PANEL, fg=_FG,
            font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(0, 4))

        depth_var = tk.StringVar(value="quick")
        depth_choices = [
            ("quick", "Quick look - a handful of safe, fast checks (good first pass)"),
            ("standard", "Standard - the usual well-rounded set most people want"),
            ("deep", "Deep - everything, including slower and more intrusive tests"),
        ]
        for value, label in depth_choices:
            tk.Radiobutton(
                win, text=label, value=value, variable=depth_var,
                bg=_PANEL, fg=_FG, selectcolor="#0a0a08",
                activebackground=_PANEL, activeforeground=_GOLD,
                font=("Segoe UI", 9), anchor="w", justify=tk.LEFT,
                wraplength=480,
            ).pack(fill=tk.X, padx=16, pady=2)

        status_label = tk.Label(
            win, text="", bg=_PANEL, fg=theme.WARNING, font=("Segoe UI", 9),
            anchor="w", justify=tk.LEFT, wraplength=480,
        )
        status_label.pack(fill=tk.X, padx=16, pady=(10, 0))

        def start():
            target = target_entry.get().strip()
            if not target:
                status_label.configure(text="Enter a domain or URL first.")
                return
            depth = depth_var.get()
            win.destroy()
            theme.add_recent_target(target)
            self._write(
                f"\noposite> audit {target} ({depth})", tag="prompt_echo",
            )
            self._set_busy(True, f"Running the {depth} audit")
            thread = threading.Thread(
                target=self._run_audit_wizard, args=(target, depth), daemon=True,
            )
            thread.start()

        tk.Button(
            win, text=f"Show me the plan",
            font=_FONT_BOLD, bg=_GOLD, fg="#161200", activebackground=theme.GOLD_SOFT,
            relief=tk.FLAT, padx=14, pady=6, command=start,
        ).pack(pady=16)

    def _run_audit_wizard(self, target: str, depth: str):
        import io
        buf = io.StringIO()
        old_stdout = sys.stdout
        sys.stdout = buf
        try:
            run_audit(
                target, depth,
                confirm_callback=self._confirm_callback_plain,
                confirm_install_callback=self._confirm_install_callback,
                print_fn=lambda s: buf.write(s + "\n"),
            )
        except Exception as e:
            buf.write(f"\nSomething went wrong running that: {e}\n")
        finally:
            sys.stdout = old_stdout

        self._work_queue.put(("output", buf.getvalue()))

    def _open_scope_manager(self):
        # A real list view for authorized targets, instead of typing
        # "authorize <target>" blind with no way to see or remove what's
        # already there.
        win = self.workspace.show_section(
            "Authorized scope",
            "Guardian's hard gate. Only targets listed here may be scanned.",
        )
        content = tk.Frame(
            win, bg=_CARD, highlightbackground=_CARD_BORDER,
            highlightthickness=1, padx=14, pady=12,
        )
        content.pack(fill=tk.BOTH, expand=True, padx=14, pady=14)

        tk.Label(
            content, text="Authorized targets", bg=_PANEL, fg=_FG,
            font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=14, pady=(14, 2))
        active_target_label = tk.Label(
            content,
            text=f"ACTIVE TARGET  ·  {getattr(self, 'active_target', None) or 'none selected'}",
            bg=_CARD_ALT, fg=_GOLD_SOFT, font=("Segoe UI", 8, "bold"),
            anchor="w", padx=10, pady=7,
        )
        active_target_label.pack(fill=tk.X, padx=14, pady=(0, 8))
        tk.Label(
            content, text="Only domains/URLs listed here can be scanned - this is Guardian's hard gate.",
            bg=_PANEL, fg=_MUTED, font=("Segoe UI", 9), anchor="w", justify=tk.LEFT,
            wraplength=390,
        ).pack(fill=tk.X, padx=14, pady=(0, 10))

        list_frame = tk.Frame(
            content, bg=_CARD_ALT, highlightbackground=_CARD_BORDER,
            highlightthickness=1, padx=8, pady=8,
        )
        list_frame.pack(fill=tk.BOTH, expand=True, padx=14)
        list_frame.grid_rowconfigure(0, weight=1)
        list_frame.grid_columnconfigure(0, weight=1)
        scope_scroll = tk.Scrollbar(
            list_frame, orient=tk.VERTICAL, bg=_CARD,
            troughcolor=_BG, activebackground=_CARD_ALT,
            relief=tk.FLAT, bd=0, highlightthickness=0,
        )
        scope_scroll.grid(row=0, column=1, sticky="ns")
        listbox = tk.Listbox(
            list_frame, bg=_CARD_ALT, fg=_FG,
            selectbackground=_CARD_HIGHLIGHT,
            selectforeground=theme.GOLD_SOFT, font=_FONT,
            borderwidth=0, highlightthickness=0,
            activestyle="none", yscrollcommand=scope_scroll.set,
        )
        listbox.grid(row=0, column=0, sticky="nsew")
        scope_scroll.configure(command=listbox.yview)
        empty_scope = tk.Label(
            list_frame, text="No targets in scope yet",
            bg=_CARD_ALT, fg=_MUTED, font=theme.UI_FONT,
        )

        def refresh():
            listbox.delete(0, tk.END)
            targets = guardian.load_scope()
            for target in targets:
                listbox.insert(tk.END, target)
            active_target = getattr(self, "active_target", None)
            if active_target in targets:
                listbox.selection_set(targets.index(active_target))
            active_target_label.configure(
                text=f"ACTIVE TARGET  ·  {active_target or 'none selected'}"
            )
            if targets:
                empty_scope.place_forget()
            else:
                empty_scope.place(relx=0.5, rely=0.5, anchor="center")

        refresh()

        add_row = tk.Frame(content, bg=_CARD)
        add_row.pack(fill=tk.X, padx=14, pady=12)
        add_entry = tk.Entry(
            add_row, bg=_BG, fg=_FG, insertbackground=_FG, font=_FONT,
            borderwidth=0, highlightthickness=1, highlightbackground=_CARD_HIGHLIGHT,
            highlightcolor=_GOLD,
        )
        add_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)
        _add_paste_menu(add_entry)

        def add_target():
            target = add_entry.get().strip()
            if not target:
                return
            accepted = messagebox.askyesno(
                "Authorize target",
                f"Confirm that you own {target} or have explicit written permission to test it. "
                "Add it to Guardian's authorized scope?",
                parent=self.root,
            )
            if not accepted:
                return
            try:
                guardian.add_to_scope(target)
            except Exception as error:
                messagebox.showerror(
                    "Could not authorize target", str(error), parent=self.root,
                )
                return
            self._set_active_target(target)
            add_entry.delete(0, tk.END)
            refresh()

        tk.Button(
            add_row, text="Authorize target", font=_FONT_BOLD,
            bg=_GOLD, fg="#161200", activebackground=theme.GOLD_SOFT,
            relief=tk.FLAT, padx=12, command=add_target,
        ).pack(side=tk.LEFT, padx=(8, 0))
        add_entry.bind("<Return>", lambda _e: add_target())

        def set_active_selected():
            sel = listbox.curselection()
            if not sel:
                return
            target = listbox.get(sel[0])
            self._set_active_target(target)
            refresh()

        def remove_selected():
            sel = listbox.curselection()
            if not sel:
                return
            target = listbox.get(sel[0])
            accepted = messagebox.askyesno(
                "Remove authorized target",
                f"Remove {target} from Guardian's authorized scope?",
                parent=self.root,
            )
            if not accepted:
                return
            guardian.remove_from_scope(target)
            if getattr(self, "active_target", None) == target:
                self.active_target = None
                self._refresh_active_target_status(None)
            refresh()

        btn_row = tk.Frame(content, bg=_CARD)
        btn_row.pack(fill=tk.X, padx=14, pady=(0, 10))
        tk.Button(
            btn_row, text="Set as active target", font=_FONT_BOLD,
            bg=_GOLD, fg="#17140b", activebackground=theme.GOLD_SOFT,
            relief=tk.FLAT, padx=10, pady=7,
            command=set_active_selected,
        ).pack(side=tk.LEFT, padx=(0, 8))
        tk.Button(
            btn_row, text="Remove selected", font=_FONT,
            bg=_PANEL, fg=_ACCENT_ERR,
            activebackground=theme.CARD_HIGHLIGHT, relief=tk.FLAT,
            padx=10, pady=7, command=remove_selected,
        ).pack(side=tk.LEFT, padx=(0, 8))

        def schedule_selected():
            sel = listbox.curselection()
            if not sel:
                return
            target = listbox.get(sel[0])
            if platform.system() != "Windows":
                messagebox.showinfo(
                    "Scheduled rechecks",
                    "Scheduling uses Windows' own Task Scheduler, so this only "
                    "works from the built .exe on Windows, not from source here.",
                )
                return
            exe = sys.executable if getattr(sys, "frozen", False) else None
            if not exe:
                messagebox.showinfo(
                    "Scheduled rechecks",
                    "This only works from the built OPOSITE.exe, not when running from source.",
                )
                return
            task_name = f"OPOSITE-recheck-{abs(hash(target))}"
            try:
                subprocess.run(
                    [
                        "schtasks", "/create", "/f", "/sc", "weekly",
                        "/tn", task_name, "/tr", f'"{exe}" --recheck "{target}"',
                    ],
                    check=True, capture_output=True,
                )
                messagebox.showinfo(
                    "Scheduled",
                    f"OPOSITE will quietly re-check {target} once a week and log "
                    f"the results to History - open the app any time to see what changed.",
                )
            except Exception as e:
                messagebox.showerror("Couldn't schedule", str(e))

        tk.Button(
            btn_row, text="Schedule weekly recheck", font=_FONT, bg=_PANEL, fg=_GOLD,
            activebackground=theme.CARD_HIGHLIGHT, relief=tk.GROOVE, padx=10, pady=6,
            command=schedule_selected,
        ).pack(side=tk.LEFT)

    def _open_history_search(self):
        # "Show me everything I ran against this domain" without
        # scrolling the whole log by hand.
        win = self.workspace.show_section(
            "Run history",
            "Search previous tool runs by tool, target, status, or summary.",
        )
        content = tk.Frame(
            win, bg=_CARD, highlightbackground=_CARD_BORDER,
            highlightthickness=1, padx=14, pady=12,
        )
        content.pack(fill=tk.BOTH, expand=True, padx=14, pady=14)

        search_row = tk.Frame(content, bg=_PANEL)
        search_row.pack(fill=tk.X, padx=14, pady=14)
        tk.Label(
            search_row, text="Search:", bg=_PANEL, fg=_FG, font=_FONT_BOLD,
        ).pack(side=tk.LEFT, padx=(0, 8))
        search_var = tk.StringVar()
        search_entry = tk.Entry(
            search_row, textvariable=search_var, bg=_BG, fg=_FG,
            insertbackground=_FG, font=_FONT, borderwidth=0,
            highlightthickness=1, highlightbackground=_CARD_HIGHLIGHT,
            highlightcolor=_GOLD,
        )
        search_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)
        search_entry.focus_set()
        _add_paste_menu(search_entry)

        results_wrap = tk.Frame(content, bg=_CARD)
        results_wrap.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 12))
        results_wrap.grid_rowconfigure(0, weight=1)
        results_wrap.grid_columnconfigure(0, weight=1)
        results = ttk.Treeview(
            results_wrap, columns=("date", "tool", "target", "status"),
            show="headings", selectmode="browse",
        )
        for column, label, width in (
            ("date", "DATE", 96),
            ("tool", "TOOL", 175),
            ("target", "TARGET", 360),
            ("status", "RESULT", 150),
        ):
            results.heading(column, text=label)
            results.column(
                column, width=width,
                anchor="w", stretch=column == "target",
            )
        results.grid(row=0, column=0, sticky="nsew")
        results_scroll = ttk.Scrollbar(results_wrap, orient="vertical", command=results.yview)
        results_scroll.grid(row=0, column=1, sticky="ns")
        results.configure(yscrollcommand=results_scroll.set)
        results.tag_configure("completed", foreground=theme.SUCCESS)
        results.tag_configure("blocked", foreground=theme.WARNING)
        results.tag_configure("error", foreground=theme.DANGER)

        def render(entries):
            results.delete(*results.get_children())
            for entry in entries:
                outcome = entry.get("outcome", "unknown")
                marker = {
                    "completed": "Completed",
                    "blocked": "Blocked by Guardian",
                    "cancelled": "Cancelled",
                    "error": "Error",
                }.get(outcome, str(outcome).replace("_", " ").title())
                timestamp = str(entry.get("timestamp", "")).split("T")[0]
                results.insert(
                    "", tk.END,
                    values=(
                        timestamp,
                        entry.get("tool", "Unknown"),
                        entry.get("target", "Local"),
                        marker,
                    ),
                    tags=(outcome if outcome in {"completed", "blocked", "error"} else "",),
                )

        current_matches: list = []

        def do_search(*_args):
            query = search_var.get().strip().lower()
            all_entries = history_mod.general_history(limit=500)
            if not query:
                current_matches[:] = all_entries[:50]
            else:
                current_matches[:] = [
                    e for e in all_entries
                    if query in e.get("tool", "").lower()
                    or query in e.get("target", "").lower()
                    or query in e.get("phrase", "").lower()
                    or query in e.get("summary", "").lower()
                ]
            render(current_matches)

        def compare_latest_two():
            # Same tool, same target, two different runs - shows what's
            # new/changed/gone between them instead of re-reading both
            # by eye.
            by_pair: dict = {}
            for e in current_matches:
                key = (e.get("tool"), e.get("target"))
                by_pair.setdefault(key, []).append(e)
            pair = next((k for k, v in by_pair.items() if len(v) >= 2), None)
            if not pair:
                messagebox.showinfo(
                    "Compare runs",
                    "Search down to one tool + target with at least two runs "
                    "in its history first (e.g. search the target's domain).",
                )
                return
            runs = sorted(by_pair[pair], key=lambda e: e["timestamp"])
            older, newer = runs[-2], runs[-1]
            diff = difflib.unified_diff(
                (older.get("summary") or "").splitlines(),
                (newer.get("summary") or "").splitlines(),
                fromfile=f"{older['timestamp'].split('T')[0]}",
                tofile=f"{newer['timestamp'].split('T')[0]}",
                lineterm="",
            )
            diff_text = "\n".join(diff) or "No difference between these two runs."

            win2 = tk.Toplevel(win)
            win2.title(f"Compare - {pair[0]} on {pair[1]}")
            win2.configure(bg=_BG)
            win2.geometry("520x360")
            box = scrolledtext.ScrolledText(
                win2, bg=_PANEL, fg=_FG, font=_MONO_FONT, wrap=tk.WORD,
                borderwidth=0, padx=10, pady=10,
            )
            box.pack(fill=tk.BOTH, expand=True)
            box.insert(tk.END, diff_text)
            box.configure(state=tk.DISABLED)

        tk.Button(
            content, text="Compare latest two runs", font=_FONT,
            bg=_PANEL, fg=_GOLD, activebackground=theme.CARD_HIGHLIGHT,
            relief=tk.GROOVE, padx=10, pady=4, command=compare_latest_two,
        ).pack(padx=14, pady=(0, 10), anchor="w")

        search_var.trace_add("write", do_search)
        do_search()

    def _open_agent_center(self):
        """Show local specialist status and run bounded, API-free diagnostics."""
        win = self.workspace.show_section(
            "Agent command center",
            "Six local specialists report build, runtime, MCP, desktop, security, and evidence status. No external AI API is used.",
        )
        content = tk.Frame(
            win, bg=_CARD, highlightbackground=_CARD_BORDER,
            highlightthickness=1, padx=14, pady=12,
        )
        content.pack(fill=tk.BOTH, expand=True, padx=14, pady=14)

        header = tk.Frame(content, bg=_CARD)
        header.pack(fill=tk.X, padx=4, pady=(2, 12))
        tk.Label(
            header, text="SPECIALIST WORKERS", bg=_CARD, fg=_GOLD,
            font=_FONT_BOLD,
        ).pack(side=tk.LEFT)
        run_button = tk.Button(
            header, text="Run all local checks", bg=_GOLD, fg="#161200",
            activebackground=theme.GOLD_SOFT, relief=tk.FLAT, padx=12, pady=6,
            font=_FONT_BOLD,
        )
        run_button.pack(side=tk.RIGHT)

        cards_frame = tk.Frame(content, bg=_CARD)
        cards_frame.pack(fill=tk.X, padx=2, pady=(0, 12))
        cards_frame.grid_columnconfigure(0, weight=1, uniform="agent-cards")
        cards_frame.grid_columnconfigure(1, weight=1, uniform="agent-cards")
        card_labels = {}
        definitions = (
            ("runtime", "Runtime agent", "Tool registry and executable availability"),
            ("build", "Build agent", "Python, packaging and Docker prerequisites"),
            ("mcp", "MCP agent", "Local MCP package and server configuration"),
            ("desktop", "Desktop agent", "Windows GUI and bundled asset readiness"),
            ("security", "Security agent", "Guardian and protected-target safeguards"),
            ("verification", "Verification agent", "Checks the evidence returned by other workers"),
        )
        for index, (agent_id, title, detail) in enumerate(definitions):
            card = tk.Frame(
                cards_frame, bg=_CARD_ALT, highlightbackground=_CARD_BORDER,
                highlightthickness=1, padx=11, pady=9,
            )
            card.grid(
                row=index // 2, column=index % 2, sticky="nsew",
                padx=5, pady=5,
            )
            tk.Label(
                card, text=title, bg=_CARD_ALT, fg=_GOLD,
                font=_FONT_BOLD, anchor="w",
            ).pack(fill=tk.X)
            tk.Label(
                card, text=detail, bg=_CARD_ALT, fg=_MUTED,
                font=("Segoe UI", 8), anchor="w", justify=tk.LEFT,
                wraplength=300,
            ).pack(fill=tk.X, pady=(3, 6))
            status_label = tk.Label(
                card, text="READY  ·  NO RUNS YET", bg=_CARD_ALT,
                fg=theme.SUCCESS, font=("Segoe UI", 9, "bold"), anchor="w",
            )
            status_label.pack(fill=tk.X)
            card_labels[agent_id] = status_label

        tk.Label(
            content, text="RECENT TASK EVIDENCE", bg=_CARD, fg=_GOLD,
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w", padx=5, pady=(2, 5))
        history = scrolledtext.ScrolledText(
            content, bg=_BG, fg=_FG, font=_MONO_FONT, wrap=tk.WORD,
            state=tk.DISABLED, borderwidth=0, padx=10, pady=8, height=7,
        )
        history.pack(fill=tk.BOTH, expand=True, padx=4, pady=(0, 4))

        def refresh():
            if not win.winfo_exists():
                return
            snapshots = {
                item["agent_id"]: item for item in self.agent_center.agent_status()
            }
            recent = self.agent_center.list_tasks(limit=12)
            latest = {}
            for task in recent:
                latest.setdefault(task.agent_id, task)
            for agent_id, label in card_labels.items():
                snapshot = snapshots[agent_id]
                task = latest.get(agent_id)
                if snapshot["running"]:
                    text, color = f"RUNNING  ·  {snapshot['running']} active", _ACCENT_WARN
                elif snapshot["queued"]:
                    text, color = f"QUEUED  ·  {snapshot['queued']} waiting", _ACCENT_WARN
                elif task:
                    text = f"{task.status.upper()}  ·  {task.finished_at or task.created_at}"
                    color = _ACCENT_OK if task.status == "succeeded" else _ACCENT_ERR
                else:
                    text, color = "READY  ·  NO RUNS YET", _ACCENT_OK
                label.configure(text=text, fg=color)

            history.configure(state=tk.NORMAL)
            history.delete("1.0", tk.END)
            if not recent:
                history.insert(tk.END, "No agent tasks have run yet.")
            else:
                for task in recent:
                    line = (
                        f"{task.created_at[:19]}  {task.agent_id:<12} "
                        f"{task.task_type:<18} {task.status.upper()}\n"
                    )
                    history.insert(tk.END, line)
                    if task.error:
                        history.insert(tk.END, f"    {task.error}\n")
                    elif isinstance(task.result, dict):
                        summary = ", ".join(
                            f"{key}={value}" for key, value in list(task.result.items())[:5]
                        )
                        history.insert(tk.END, f"    {summary[:220]}\n")
            history.configure(state=tk.DISABLED)

        def run_checks():
            run_button.configure(state=tk.DISABLED, text="Running checks...")
            work = (
                ("runtime", "runtime_audit"),
                ("build", "build_check"),
                ("mcp", "mcp_check"),
                ("desktop", "desktop_check"),
                ("security", "security_audit"),
            )
            try:
                task_ids = [
                    self.agent_center.submit(agent_id, task_type, {})
                    for agent_id, task_type in work
                ]
            except Exception as exc:
                run_button.configure(state=tk.NORMAL, text="Run all local checks")
                messagebox.showerror("Agent command center", str(exc), parent=win)
                return

            def poll():
                if not win.winfo_exists():
                    return
                records = [self.agent_center.get_task(task_id) for task_id in task_ids]
                if any(record is None or record.status in {"queued", "running"} for record in records):
                    refresh()
                    self.root.after(400, poll)
                    return
                verification_id = getattr(poll, "verification_id", None)
                if verification_id is None:
                    try:
                        poll.verification_id = self.agent_center.submit(
                            "verification", "evidence_review",
                            {"task_ids": task_ids},
                        )
                    except Exception as exc:
                        history.configure(state=tk.NORMAL)
                        history.insert(tk.END, f"\nEvidence review could not start: {exc}\n")
                        history.configure(state=tk.DISABLED)
                        run_button.configure(state=tk.NORMAL, text="Run all local checks")
                        refresh()
                        return
                    self.root.after(250, poll)
                    return
                verification = self.agent_center.get_task(verification_id)
                if verification is None or verification.status in {"queued", "running"}:
                    refresh()
                    self.root.after(400, poll)
                    return
                refresh()
                run_button.configure(state=tk.NORMAL, text="Run all local checks")

            poll.verification_id = None
            poll()

        run_button.configure(command=run_checks)
        refresh()

    def _open_dashboard(self):
        """Show a calm overview of authorized targets and recorded security health."""
        page = self.workspace.show_section(
            "Security dashboard",
            "A clear view of the targets in Guardian and the results recorded for each one.",
        )
        targets = guardian.load_scope()
        scored = [(target, compute_for_target(target)) for target in targets]
        scored.sort(key=lambda pair: pair[1].score)

        total_runs = sum(max(0, int(getattr(item, "scans_run", 0) or 0)) for _, item in scored)
        total_findings = sum(max(0, int(getattr(item, "total_findings", 0) or 0)) for _, item in scored)
        metrics = (
            ("AUTHORIZED TARGETS", len(scored), "Protected by Guardian scope"),
            ("RECORDED SCANS", total_runs, "Across saved targets"),
            ("RECORDED FINDINGS", total_findings, "From available scan history"),
        )
        summary = tk.Frame(page, bg=_BG)
        summary.pack(fill=tk.X, pady=(0, 14))
        for column in range(3):
            summary.grid_columnconfigure(column, weight=1, uniform="dashboard-metrics")
        for column, (label, value, detail) in enumerate(metrics):
            card = tk.Frame(
                summary, bg=_CARD, highlightbackground=_CARD_BORDER,
                highlightthickness=1, padx=15, pady=12,
            )
            card.grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 5, 5 if column < 2 else 0))
            tk.Label(
                card, text=label, bg=_CARD, fg=_MUTED,
                font=("Segoe UI", 8, "bold"), anchor="w",
            ).pack(fill=tk.X)
            tk.Label(
                card, text=f"{value:,}", bg=_CARD, fg=_GOLD,
                font=("Segoe UI", 23, "bold"), anchor="w",
            ).pack(fill=tk.X, pady=(3, 1))
            tk.Label(
                card, text=detail, bg=_CARD, fg=_MUTED,
                font=("Segoe UI", 8), anchor="w",
            ).pack(fill=tk.X)

        content = tk.Frame(
            page, bg=_CARD, highlightbackground=_CARD_BORDER,
            highlightthickness=1, padx=16, pady=14,
        )
        content.pack(fill=tk.BOTH, expand=True)
        heading = tk.Frame(content, bg=_CARD)
        heading.pack(fill=tk.X, pady=(0, 10))
        tk.Label(
            heading, text="TARGET OVERVIEW", bg=_CARD, fg=_FG,
            font=_FONT_BOLD, anchor="w",
        ).pack(side=tk.LEFT)
        tk.Label(
            heading, text=f"{len(scored)} IN SCOPE", bg=_CARD_ALT, fg=_GOLD_SOFT,
            font=("Segoe UI", 8, "bold"), padx=9, pady=4,
        ).pack(side=tk.RIGHT)

        if not scored:
            empty = tk.Frame(
                content, bg=_CARD_ALT, highlightbackground=_CARD_BORDER,
                highlightthickness=1, padx=20, pady=24,
            )
            empty.pack(fill=tk.BOTH, expand=True, pady=(2, 0))
            tk.Label(
                empty, text="No authorized targets yet", bg=_CARD_ALT, fg=_FG,
                font=("Segoe UI", 15, "bold"),
            ).pack(anchor="center", pady=(0, 5))
            tk.Label(
                empty, text="Add a website you own or have permission to test. Guardian will enforce that scope.",
                bg=_CARD_ALT, fg=_MUTED, font=_FONT, wraplength=620,
                justify=tk.CENTER,
            ).pack(anchor="center", pady=(0, 12))
            tk.Button(
                empty, text="Manage authorized scope", bg=_GOLD, fg="#17140b",
                activebackground=_GOLD_SOFT, relief=tk.FLAT, bd=0,
                padx=14, pady=8, font=_FONT_BOLD, cursor="hand2",
                command=self._open_scope_manager,
            ).pack(anchor="center")
            return

        for target, health in scored:
            row = tk.Frame(
                content, bg=_CARD_ALT, highlightbackground=_CARD_BORDER,
                highlightthickness=1, padx=13, pady=10,
            )
            row.pack(fill=tk.X, pady=4)
            top_line = tk.Frame(row, bg=_CARD_ALT)
            top_line.pack(fill=tk.X)
            tk.Label(
                top_line, text=target, bg=_CARD_ALT, fg=_FG,
                font=_FONT_BOLD, anchor="w",
            ).pack(side=tk.LEFT, fill=tk.X, expand=True)
            score = max(0, min(100, int(getattr(health, "score", 0) or 0)))
            tk.Label(
                top_line, text=f"{getattr(health, 'grade', '—')}   {score}/100",
                bg=_CARD, fg=_GOLD_SOFT, font=("Segoe UI", 9, "bold"),
                padx=10, pady=4,
            ).pack(side=tk.RIGHT)
            scans = max(0, int(getattr(health, "scans_run", 0) or 0))
            findings = max(0, int(getattr(health, "total_findings", 0) or 0))
            detail = (
                f"{scans} recorded scan(s)   ·   {findings} finding(s)"
                if scans else f"Not scanned yet   ·   {getattr(health, 'note', 'No scan history available')}"
            )
            tk.Label(
                row, text=detail, bg=_CARD_ALT, fg=_MUTED,
                font=("Segoe UI", 9), anchor="w",
            ).pack(fill=tk.X, pady=(6, 7))
            bar = tk.Canvas(
                row, height=5, bg=_BORDER, highlightthickness=0, bd=0,
            )
            bar.pack(fill=tk.X)
            def draw_score(event, canvas=bar, amount=score):
                canvas.delete("all")
                width = max(0, int(event.width * amount / 100))
                if width:
                    canvas.create_rectangle(0, 0, width, 5, fill=_GOLD, outline="")
            bar.bind("<Configure>", draw_score)
        
    def _open_settings(self):
        """Present settings as focused cards instead of one long settings form."""
        page = self.workspace.show_section(
            "Settings",
            "Control the desktop appearance, review beta access, and export your records.",
        )
        grid = tk.Frame(page, bg=_BG)
        grid.pack(fill=tk.BOTH, expand=True)
        grid.grid_columnconfigure(0, weight=1, uniform="settings-cards")
        grid.grid_columnconfigure(1, weight=1, uniform="settings-cards")

        def make_card(parent, title, description, row, column, columnspan=1):
            card = tk.Frame(
                parent, bg=_CARD, highlightbackground=_CARD_BORDER,
                highlightthickness=1, padx=17, pady=15,
            )
            card.grid(
                row=row, column=column, columnspan=columnspan,
                sticky="nsew", padx=(0 if column == 0 else 6, 6 if columnspan == 1 else 0),
                pady=(0, 12),
            )
            tk.Label(
                card, text=title.upper(), bg=_CARD, fg=_GOLD,
                font=("Segoe UI", 9, "bold"), anchor="w",
            ).pack(fill=tk.X)
            tk.Label(
                card, text=description, bg=_CARD, fg=_MUTED,
                font=("Segoe UI", 9), anchor="w", justify=tk.LEFT,
                wraplength=360,
            ).pack(fill=tk.X, pady=(5, 12))
            return card

        appearance = make_card(
            grid, "Appearance", "Choose the accent used throughout OPOSITE. Changes take effect after restarting the app.",
            0, 0,
        )
        swatch_row = tk.Frame(appearance, bg=_CARD)
        swatch_row.pack(fill=tk.X, pady=(0, 8))
        for name, hex_value in theme.PRESETS.items():
            tk.Button(
                swatch_row, text=name, bg=hex_value, fg="#17140b",
                activebackground=hex_value, activeforeground="#17140b",
                relief=tk.FLAT, bd=0, padx=9, pady=7,
                font=("Segoe UI", 8, "bold"), cursor="hand2",
                command=lambda value=hex_value: self._save_accent_preset(value),
            ).pack(fill=tk.X, pady=3)

        tk.Button(
            appearance, text="Choose custom accent", font=_FONT_BOLD,
            bg=_CARD_ALT, fg=_FG, activebackground=_CARD_HIGHLIGHT,
            activeforeground=_GOLD_SOFT, relief=tk.FLAT, bd=0,
            padx=12, pady=7, cursor="hand2",
            command=self._choose_custom_accent,
        ).pack(anchor="w", pady=(4, 0))

        beta = make_card(
            grid, "Beta access", "OPOSITE is temporarily free while the released tools are tested and feedback is collected.",
            0, 1,
        )
        tk.Label(
            beta, text="PUBLIC BETA  ·  FREE ACCESS",
            bg=_CARD_ALT, fg=theme.SUCCESS,
            font=("Segoe UI", 8, "bold"), padx=10, pady=6,
        ).pack(anchor="w", pady=(0, 9))
        tk.Label(
            beta,
            text="All released Standard and Pro tools are available without a licence key or payment during beta. Pro Max is not part of this release.",
            bg=_CARD, fg=_FG, font=_FONT, wraplength=340,
            justify=tk.LEFT, anchor="w",
        ).pack(fill=tk.X)

        reports = make_card(
            grid, "Reports and records",
            "Export a readable Markdown report with saved target health and previous tool runs.",
            1, 0, columnspan=2,
        )
        tk.Button(
            reports, text="Export report", font=_FONT_BOLD,
            bg=_GOLD, fg="#17140b", activebackground=_GOLD_SOFT,
            relief=tk.FLAT, bd=0, padx=15, pady=8, cursor="hand2",
            command=self._export_report,
        ).pack(anchor="w")

    def _save_accent_preset(self, hex_value: str):
        theme.set_accent(hex_value)
        messagebox.showinfo(
            "Appearance saved",
            "Your accent colour is saved. Restart OPOSITE to apply it across the desktop.",
            parent=self.root,
        )

    def _choose_custom_accent(self):
        _rgb, hex_value = colorchooser.askcolor(
            title="Choose OPOSITE accent", parent=self.root,
            color=theme.get_accent(),
        )
        if hex_value:
            self._save_accent_preset(hex_value)

    def _export_report(self):
        path = filedialog.asksaveasfilename(
            title="Save report as",
            defaultextension=".md",
            filetypes=[("Markdown report", "*.md"), ("All files", "*.*")],
            initialfile="oposite-report.md",
        )
        if not path:
            return
        entries = history_mod.general_history(limit=1000)
        lines = ["# OPOSITE report", ""]
        targets = guardian.load_scope()
        if targets:
            lines.append("## Health by target")
            for target in targets:
                hs = compute_for_target(target)
                if hs.scans_run == 0:
                    lines.append(f"- **{target}** - not scanned yet")
                else:
                    lines.append(
                        f"- **{target}** - grade {hs.grade} ({hs.score}/100), "
                        f"{hs.total_findings} finding(s) across {hs.scans_run} scan(s)"
                    )
            lines.append("")
        lines.append("## Everything run")
        for e in entries:
            ts = e["timestamp"].split("T")[0]
            lines.append(f"- [{ts}] **{e['tool']}** on `{e['target']}` - {e['outcome']}")
            if e.get("summary"):
                lines.append(f"  - {e['summary']}")
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            messagebox.showinfo("Report saved", f"Saved to:\n{path}")
        except Exception as e:
            messagebox.showerror("Couldn't save report", str(e))

    def _confirm_callback_plain(self, message: str) -> bool:
        # run_audit's confirm_callback is called with a plain yes/no
        # question (not an Intent object, unlike the normal per-tool
        # confirm path) - route it straight to the same dialog box.
        return self._confirm_dialog(message)

    def _on_submit(self, _event=None):
        text = self.entry.get().strip()
        if not text:
            return
        self.entry.delete(0, tk.END)
        self._write(f"oposite> {text}", tag="prompt_echo")

        if text.lower() in ("exit", "quit"):
            self.root.quit()
            return

        # Remove stale next steps before starting a different operation.
        self._show_recommendations(())
        # Run the real engine on a worker thread so a slow tool (nmap,
        # amass, anything hitting the network) never freezes the window.
        self._set_busy(True, "Running")
        thread = threading.Thread(target=self._run_command, args=(text,), daemon=True)
        thread.start()

    def _run_command(self, text: str):
        # Capture everything cli.handle_input() prints, since it's
        # written for a terminal and calls print() directly - redirect
        # stdout for the duration of this one call, then hand the
        # captured text back to the main thread through the queue.
        import io
        buf = io.StringIO()
        old_stdout = sys.stdout
        sys.stdout = buf
        recommendations = []

        def collect_recommendations(intent, result):
            if intent.target:
                try:
                    if intent.target in guardian.load_scope():
                        self.active_target = intent.target
                        self.root.after(
                            0, lambda target=intent.target: self._refresh_active_target_status(target)
                        )
                except Exception:
                    # Target display state must never affect Guardian or execution.
                    pass
            recommendations.extend(
                recommend_next_steps(intent.tool, intent.target, result)
            )

        try:
            handle_input(
                text,
                confirm_callback=self._confirm_callback,
                confirm_install_callback=self._confirm_install_callback,
                result_callback=collect_recommendations,
            )
        except Exception as e:
            buf.write(f"\nSomething went wrong running that: {e}\n")
        finally:
            sys.stdout = old_stdout

        self._work_queue.put(("output", (buf.getvalue(), tuple(recommendations))))

    def _drain_queue(self):
        try:
            while True:
                kind, payload = self._work_queue.get_nowait()
                if kind == "output":
                    output_text, recommendations = payload
                    self._write(output_text)
                    self._show_recommendations(recommendations)
                    self._set_busy(False)
        except queue.Empty:
            pass
        self.root.after(80, self._drain_queue)


def _run_recheck_headless(target: str):
    # Launched by a scheduled Windows task (see the Scope Manager's
    # "Schedule weekly recheck") - no window, just runs a standard-depth
    # audit and logs it to history like any other run, so the next time
    # someone opens the app, History/Dashboard just show it.
    def always_yes(_msg: str) -> bool:
        return True  # a scheduled, unattended run can't wait on a click

    try:
        run_audit(
            target, "standard",
            confirm_callback=always_yes,
            confirm_install_callback=always_yes,
            print_fn=print,
        )
    except Exception as e:
        print(f"Scheduled recheck of {target} failed: {e}")


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "--recheck":
        _run_recheck_headless(sys.argv[2])
        return
    root = tk.Tk()
    OpositeApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
