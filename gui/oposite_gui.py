#!/usr/bin/env python3
"""
OPOSITE's Windows desktop tool manager.

The app manages the local Kali WSL2 environment and package catalogue.
It does not parse scanner commands, launch scanners or act as a terminal.
Users install packages through Kali APT and run them themselves in Kali.
"""

import sys
import uuid
import os
import ctypes

# The Windows desktop application manages packages in the user's local Kali WSL2.
os.environ["OPOSITE_LOCAL_ONLY"] = "1"

# The built .exe is compiled with --windowed (no console window), and on
# Windows that means sys.stdout/sys.stderr are None. Keep those streams
# safe for dependency and package-manager status messages emitted while
# the desktop app is setting up its local environment. This happens before
# any other import that might print during module initialization.
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")

import json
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

from gui.tools_panel import ToolsPanel, _add_paste_menu  # noqa: E402
from gui import theme  # noqa: E402
from reporting import history as history_mod  # noqa: E402
from reporting.health_score import compute_for_target  # noqa: E402
from guardian import guardian  # noqa: E402
from gui.legal_terms import TermsError, acceptance_is_current, format_terms, load_terms, write_acceptance_record  # noqa: E402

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

        # Show the authorized-use notice once, after the window has had a
        # moment to actually appear on screen - never before anything has
        # run, since this needs to be read before opening the package catalogue, not after.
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

        hero = theme.RoundedFrame(
            page, fill=_CARD,
            outline=_CARD_BORDER, radius=theme.RADIUS_HERO, padx=18, pady=13,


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
            stage = theme.RoundedFrame(
                stages, fill=_CARD,
                outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=8, pady=10,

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

        progress_card = theme.RoundedFrame(
            page, fill=_CARD,
            outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=16, pady=12,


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
        folder = os.path.join(os.path.expanduser("~"), ".oposite")
        return os.path.join(folder, "terms_acceptance.json")

    def _maybe_show_terms(self):
        marker = self._terms_marker_path()
        try:
            terms = load_terms()
        except TermsError as error:
            messagebox.showerror("Terms unavailable", str(error), parent=self.root)
            self.root.destroy()
            return

        if acceptance_is_current(marker, terms):
            return

        win = tk.Toplevel(self.root)
        win.title("OPOSITE · Authorized use terms")
        win.configure(bg=_BG)
        win.geometry("720x650")
        win.minsize(560, 480)
        win.transient(self.root)
        win.grab_set()
        self._enable_dark_titlebar(win)

        page = tk.Frame(win, bg=_BG, padx=20, pady=18)
        page.pack(fill=tk.BOTH, expand=True)
        tk.Label(
            page, text="OPOSITE  /  AUTHORIZED USE ONLY",
            bg=_BG, fg=_GOLD_SOFT, font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w")
        tk.Label(
            page, text=f"Terms version {terms['version']}",
            bg=_BG, fg=_MUTED, font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(4, 10))
        text_view = scrolledtext.ScrolledText(
            page, wrap=tk.WORD, height=20, bg=_CARD, fg=_FG,
            insertbackground=_FG, relief=tk.FLAT, borderwidth=0,
            font=("Segoe UI", 9), padx=14, pady=12,
            highlightthickness=1, highlightbackground=_CARD_BORDER,
            highlightcolor=_GOLD,
        )
        text_view.pack(fill=tk.BOTH, expand=True)
        text_view.insert("1.0", format_terms(terms))
        text_view.configure(state=tk.DISABLED)

        buttons = tk.Frame(page, bg=_BG)
        buttons.pack(fill=tk.X, pady=(12, 0))

        def decline():
            try:
                win.grab_release()
            except tk.TclError:
                pass
            win.destroy()
            self.root.destroy()

        def accept():
            try:
                write_acceptance_record(marker, terms)
            except (TermsError, OSError, ValueError) as error:
                messagebox.showerror(
                    "Could not record acceptance",
                    f"{error}\n\nOPOSITE cannot continue without recording this acceptance.",
                    parent=win,
                )
                return
            try:
                win.grab_release()
            except tk.TclError:
                pass
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", decline)
        win.bind("<Escape>", lambda _event: decline())
        tk.Button(
            buttons, text="Decline and exit", font=_FONT_BOLD,
            bg=_CARD_ALT, fg=_FG, activebackground=_CARD_HIGHLIGHT,
            relief=tk.FLAT, bd=0, padx=14, pady=9, command=decline,
        ).pack(side=tk.RIGHT)
        tk.Button(
            buttons, text="Accept and continue", font=_FONT_BOLD,
            bg=_GOLD, fg="#17140b", activebackground=theme.GOLD_SOFT,
            relief=tk.FLAT, bd=0, padx=16, pady=9, command=accept,
        ).pack(side=tk.RIGHT, padx=(0, 8))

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
        # OPOSITE manages local Kali packages. Users launch tools themselves
        # from the Kali terminal; this desktop does not execute scanner commands.
        from gui.workspace import DesktopWorkspace
        from engine.agent_checks import create_local_agent_center

        self.agent_center = create_local_agent_center()
        self._workspace = DesktopWorkspace(self)
        self.root.protocol("WM_DELETE_WINDOW", self._close_application)

    def _close_application(self):
        self.agent_center.shutdown(wait=False)
        self.root.destroy()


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
        """One-switch, animated setup for the local Kali environment."""
        from engine.kali_environment import inspect_environment, install_kali

        page = self.workspace.show_section(
            "Kali Linux setup",
            "One switch prepares the local environment for your selected tools.",
        )
        card = theme.RoundedFrame(
            page, fill=_CARD,
            outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=16, pady=12,

        )
        card.pack(fill=tk.X, anchor="n")
        tk.Label(
            card, text="OPOSITE  /  LOCAL CYBER ENVIRONMENT", bg=_CARD,
            fg=_GOLD, font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w")

        status_var = tk.StringVar(value="Checking your system…")
        tk.Label(
            card, textvariable=status_var, bg=_CARD, fg=_FG,
            font=("Segoe UI", 14, "bold"), anchor="w",
        ).pack(fill=tk.X, pady=(10, 4))
        detail_var = tk.StringVar(value="")
        tk.Label(
            card, textvariable=detail_var, bg=_CARD, fg=_MUTED,
            font=_FONT, justify=tk.LEFT, anchor="w", wraplength=650,
        ).pack(fill=tk.X, pady=(0, 12))

        # Compact cyber-style activity panel: a restrained scan pulse and
        # grid, using native Tk drawing so it works in the packaged app.
        visual = tk.Canvas(card, height=104, bg="#0b1016", highlightthickness=1,
                           highlightbackground=_CARD_BORDER, bd=0)
        visual.pack(fill=tk.X, pady=(0, 12))
        tick = {"value": 0, "active": False, "after": None}

        def paint():
            visual.delete("all")
            width = max(visual.winfo_width(), 320)
            height = 104
            for x in range(0, width, 24):
                visual.create_line(x, 0, x, height, fill="#17232b")
            for y in range(0, height, 18):
                visual.create_line(0, y, width, y, fill="#17232b")
            cx, cy = width // 2, height // 2
            visual.create_oval(cx-27, cy-27, cx+27, cy+27, outline="#5b4825", width=1)
            visual.create_oval(cx-17, cy-17, cx+17, cy+17, outline="#8c6b30", width=1)
            if tick["active"]:
                radius = 9 + (tick["value"] % 24)
                visual.create_oval(cx-radius, cy-radius, cx+radius, cy+radius,
                                   outline=_GOLD, width=2)
                y = 10 + (tick["value"] * 7) % 84
                visual.create_line(14, y, width-14, y, fill="#b18a3d", width=1)
                visual.create_text(14, 10, text="SYSTEM INITIALIZATION  /  LIVE",
                                   anchor="nw", fill=_GOLD_SOFT,
                                   font=("Segoe UI", 7, "bold"))
            else:
                visual.create_oval(cx-5, cy-5, cx+5, cy+5, fill=_GOLD, outline="")
                visual.create_text(14, 10, text="LOCAL ENVIRONMENT  /  STANDBY",
                                   anchor="nw", fill=_MUTED,
                                   font=("Segoe UI", 7, "bold"))

        def animate():
            if not tick["active"] or not visual.winfo_exists():
                return
            tick["value"] += 1
            paint()
            tick["after"] = self.root.after(70, animate)

        def set_activity(active):
            tick["active"] = active
            if not active and tick["after"] is not None:
                try:
                    self.root.after_cancel(tick["after"])
                except tk.TclError:
                    pass
                tick["after"] = None
            paint()
            if active:
                animate()

        visual.bind("<Configure>", lambda _event: paint())

        switch = tk.Canvas(card, width=94, height=48, bg=_CARD,
                           highlightthickness=0, bd=0, cursor="hand2")
        switch.pack(anchor="w", pady=(0, 6))
        switch_state = {"on": False, "busy": False}

        def draw_switch():
            switch.delete("all")
            on = switch_state["on"]
            fill = _GOLD if on else "#303943"
            switch.create_oval(2, 4, 46, 44, fill=fill, outline=fill)
            switch.create_rectangle(24, 4, 70, 44, fill=fill, outline=fill)
            switch.create_oval(48, 4, 92, 44, fill=fill, outline=fill)
            knob_x = 49 if on else 25
            switch.create_oval(knob_x-16, 8, knob_x+16, 40,
                               fill="#111820", outline="#e8cf91" if on else "#64717e", width=1)

        def set_switch(on):
            switch_state["on"] = on
            draw_switch()

        def refresh():
            state = inspect_environment()
            status_var.set(state.summary)
            detail_var.set(state.detail)
            if not state.supported:
                set_switch(False)
                switch_state["busy"] = True
                set_activity(False)
                switch.configure(cursor="arrow")
            elif state.kali_installed and state.kali_wsl_version == 2:
                set_switch(True)
                switch_state["busy"] = False
                set_activity(False)
                detail_var.set(state.detail + " Your Kali environment is ready. Choose tools individually in the catalogue.")
            else:
                set_switch(False)
                switch_state["busy"] = False
                set_activity(False)

        def setup():
            if switch_state["busy"] or switch_state["on"]:
                return
            switch_state["busy"] = True
            set_switch(True)
            set_activity(True)
            status_var.set("Powering on your cyber environment…")
            detail_var.set(
                "OPOSITE is preparing WSL2 and Kali. Windows may show an administrator approval prompt; "
                "a restart may be required. Your existing Linux distributions are not removed."
            )

            def worker():
                try:
                    result = install_kali(confirmed=True)
                    output = (result.stdout or "") + "\n" + (result.stderr or "")
                    if result.returncode != 0:
                        raise RuntimeError(output.strip() or f"WSL setup exited with code {result.returncode}.")
                    if output.startswith("RESTART_REQUIRED:"):
                        message = output.split(":", 1)[1].strip()
                        def restart_required():
                            set_activity(False)
                            switch_state["busy"] = False
                            set_switch(False)
                            status_var.set("Restart Windows to continue")
                            detail_var.set(message + " Reopen OPOSITE and turn the switch on again.")
                        self.root.after(0, restart_required)
                        return

                    # WSL registers Kali separately from its first-run Linux
                    # account creation. Launch it automatically so the user
                    # does not have to find or open a second setup control.
                    process = subprocess.Popen(
                        ["wsl.exe", "--distribution", "kali-linux"],
                        creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
                    )
                    def first_run():
                        set_activity(False)
                        switch_state["busy"] = False
                        status_var.set("One-time Kali account setup")
                        detail_var.set(
                            "Kali has opened automatically. Complete its first-run username and password prompt, "
                            "then return here. OPOSITE never sees or stores that password."
                        )
                        set_switch(True)
                    self.root.after(0, first_run)

                    def wait_for_first_run():
                        process.wait()
                        try:
                            self.root.after(0, refresh)
                        except tk.TclError:
                            pass
                    threading.Thread(target=wait_for_first_run, daemon=True).start()
                except Exception as exc:
                    message = str(exc)
                    def failed():
                        set_activity(False)
                        switch_state["busy"] = False
                        set_switch(False)
                        status_var.set("Setup needs attention")
                        detail_var.set(message)
                    self.root.after(0, failed)

            threading.Thread(target=worker, daemon=True).start()

        switch.bind("<Button-1>", lambda _event: setup())
        switch.bind("<Enter>", lambda _event: switch.configure(cursor="hand2"))
        switch.bind("<Leave>", lambda _event: switch.configure(cursor="arrow" if switch_state["busy"] else "hand2"))
        tk.Label(
            card, text="POWER  /  ON", bg=_CARD, fg=_GOLD_SOFT,
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w")
        tk.Label(
            card,
            text="One-time Windows approval or restart may still be required. Switching off is not an uninstall.",
            bg=_CARD, fg=_MUTED, font=("Segoe UI", 8), anchor="w",
        ).pack(fill=tk.X, pady=(8, 0))
        draw_switch()
        refresh()

    def _open_tools_panel(self):
        """Show the Kali-backed package catalogue in the main workspace."""
        host = self.workspace.show_section(
            "Tools catalogue",
            "Discover, download and install offensive-security packages into your local Kali Linux environment.",
        )
        self._tools_panel = ToolsPanel(host)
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

    def _open_help_center(self):
        """Explain the local Kali package workflow without starting tools."""
        page = self.workspace.show_section(
            "Help center",
            "OPOSITE manages the local Kali catalogue. You run the installed tools in Kali yourself.",
        )
        card = theme.RoundedFrame(
            page, fill=_CARD,
            outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=16, pady=12,

        )
        card.pack(fill=tk.X, anchor="n")

        guide_card = theme.RoundedFrame(
            page, fill=_CARD,
            outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=16, pady=12,


        )
        guide_card.pack(fill=tk.X, pady=(10, 0))
        tk.Label(
            guide_card, text="FIND A TOOL GUIDE", bg=_CARD,
            fg=_GOLD_SOFT, font=_FONT_BOLD,
        ).pack(anchor="w")
        tk.Label(
            guide_card,
            text="Search the synced Kali catalogue by tool name or package. Select a result to open its individual guide.",
            bg=_CARD, fg=_MUTED, font=_FONT, justify=tk.LEFT,
            wraplength=700,
        ).pack(anchor="w", pady=(3, 8))
        guide_search = tk.StringVar()
        guide_entry = tk.Entry(
            guide_card, textvariable=guide_search, bg=_CARD_ALT,
            fg=_FG, insertbackground=_FG, relief=tk.FLAT,
            highlightthickness=1, highlightbackground=_CARD_BORDER,
            font=("Segoe UI", 9),
        )
        guide_entry.pack(fill=tk.X, ipady=6)
        guide_results = tk.Listbox(
            guide_card, height=5, bg=_CARD_ALT, fg=_FG,
            selectbackground=_CARD_HIGHLIGHT, selectforeground=_GOLD_SOFT,
            relief=tk.FLAT, highlightthickness=0,
            font=("Segoe UI", 9), activestyle="none",
        )
        guide_results.pack(fill=tk.X, pady=(7, 0))
        guide_status = tk.Label(
            guide_card, text="", bg=_CARD, fg=_MUTED,
            font=("Segoe UI", 8), anchor="w",
        )
        guide_status.pack(fill=tk.X, pady=(5, 0))

        def available_guides():
            panel = getattr(self, "_tools_panel", None)
            catalogue = getattr(panel, "catalogue", None)
            return getattr(catalogue, "tools", {}) if catalogue else {}

        def refresh_guides(*_args):
            guide_results.delete(0, tk.END)
            tools = available_guides()
            query = guide_search.get().strip().lower()
            matches = [
                package for package, tool in tools.items()
                if not query or query in package.lower()
                or query in tool.name.lower()
                or query in tool.description.lower()
            ]
            for package in matches[:100]:
                tool = tools[package]
                guide_results.insert(tk.END, f"{tool.name}  ·  {package}")
            guide_status.configure(
                text=(f"{len(matches)} matching guides" if tools else
                      "Open Tools, sync the Kali catalogue, then return here.")
            )

        def open_selected_guide(_event=None):
            selection = guide_results.curselection()
            if not selection:
                return
            tools = available_guides()
            visible = [
                package for package, tool in tools.items()
                if not guide_search.get().strip().lower()
                or guide_search.get().strip().lower() in package.lower()
                or guide_search.get().strip().lower() in tool.name.lower()
                or guide_search.get().strip().lower() in tool.description.lower()
            ][:100]
            if selection[0] >= len(visible):
                return
            panel = getattr(self, "_tools_panel", None)
            catalogue = getattr(panel, "catalogue", None)
            if catalogue is not None:
                package = visible[selection[0]]
                catalogue._show_guide(tools[package], page)

        guide_search.trace_add("write", refresh_guides)
        guide_results.bind("<Double-1>", open_selected_guide)
        tk.Button(
            guide_card, text="Open selected guide", command=open_selected_guide,
            bg=_CARD_ALT, fg=_GOLD_SOFT, activebackground=_CARD_HIGHLIGHT,
            activeforeground=_GOLD, relief=tk.FLAT, bd=0, padx=12, pady=6,
            font=_FONT_BOLD, cursor="hand2",
        ).pack(anchor="e", pady=(6, 0))
        refresh_guides()

        tk.Label(
            card, text="HOW TO USE OPOSITE", bg=_CARD, fg=_GOLD,
            font=_FONT_BOLD,
        ).pack(anchor="w", pady=(0, 10))
        steps = (
            ("1. Set up Kali Linux", "Open Kali Linux setup and complete the WSL2 installation."),
            ("2. Sync the catalogue", "Open Tools and sync the official Kali package metadata."),
            ("3. Install tools", "Select the packages you need. OPOSITE checks the APT plan before installing."),
            ("4. Run tools in Kali", "Open the Kali terminal and run the installed tools yourself. OPOSITE does not execute scans."),
            ("5. Stay authorized", "Only test systems you own or have explicit permission to assess."),
        )
        for title, detail in steps:
            row = tk.Frame(card, bg=_CARD_ALT, padx=12, pady=10)
            row.pack(fill=tk.X, pady=4)
            tk.Label(
                row, text=title, bg=_CARD_ALT, fg=_GOLD_SOFT,
                font=_FONT_BOLD, anchor="w",
            ).pack(fill=tk.X)
            tk.Label(
                row, text=detail, bg=_CARD_ALT, fg=_MUTED,
                font=_FONT, anchor="w", justify=tk.LEFT, wraplength=700,
            ).pack(fill=tk.X, pady=(3, 0))

    def _open_scope_manager(self):
        # A real list view for authorized targets, instead of typing
        # "authorize <target>" blind with no way to see or remove what's
        # already there.
        win = self.workspace.show_section(
            "Authorized scope",
            "Keep a record of systems you own or have permission to assess. Adding a target here does not launch or authorize a scan.",
        )
        content = theme.RoundedFrame(
            win, fill=_CARD,
            outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=12, pady=8,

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
            content, text=(
                "Saved targets help organize authorized work. OPOSITE does not verify permission "
                "or technically restrict commands you launch directly in Kali."
            ),
            bg=_PANEL, fg=_MUTED, font=("Segoe UI", 9), anchor="w", justify=tk.LEFT,
            wraplength=390,
        ).pack(fill=tk.X, padx=14, pady=(0, 10))

        list_frame = theme.RoundedFrame(
            content, fill=_CARD_ALT,
            outline=_CARD_BORDER, radius=theme.RADIUS_CONTROL, padx=8, pady=8,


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

    def _open_history_search(self):
        # "Show me everything I ran against this domain" without
        # scrolling the whole log by hand.
        win = self.workspace.show_section(
            "Run history",
            "Search previous tool runs by tool, target, status, or summary.",
        )
        content = theme.RoundedFrame(
            win, fill=_CARD,
            outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=12, pady=8,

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
        content = theme.RoundedFrame(
            win, fill=_CARD,
            outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=12, pady=8,

        )
        content.pack(fill=tk.BOTH, expand=True, padx=14, pady=14)

        header = tk.Frame(content, bg=_CARD)
        header.pack(fill=tk.X, padx=4, pady=(2, 12))
        tk.Label(
            header, text="LOCAL DIAGNOSTICS", bg=_CARD, fg=_GOLD,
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
            ("runtime", "Kali runtime", "WSL2 and Kali environment readiness"),
            ("build", "Build agent", "Python, packaging and Docker prerequisites"),
            ("mcp", "MCP agent", "Local MCP package and server configuration"),
            ("desktop", "Desktop agent", "Windows GUI and bundled asset readiness"),
            ("security", "Security agent", "Guardian and protected-target safeguards"),
            ("verification", "Verification agent", "Checks the evidence returned by other workers"),
        )
        for index, (agent_id, title, detail) in enumerate(definitions):
            card = theme.RoundedFrame(
                cards_frame, fill=_CARD_ALT,
                outline=_CARD_BORDER, radius=theme.RADIUS_CONTROL, padx=11, pady=9,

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
            card = theme.RoundedFrame(
                summary, fill=_CARD,
                outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=14, pady=10,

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

        content = theme.RoundedFrame(
            page, fill=_CARD,
            outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=14, pady=11,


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
            empty = theme.RoundedFrame(
                content, fill=_CARD_ALT,
                outline=_CARD_BORDER, radius=theme.RADIUS_CONTROL, padx=16, pady=16,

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
            row = theme.RoundedFrame(
                content, fill=_CARD_ALT,
                outline=_CARD_BORDER, radius=theme.RADIUS_CONTROL, padx=12, pady=8,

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
            card = theme.RoundedFrame(
                parent, fill=_CARD,
                outline=_CARD_BORDER, radius=theme.RADIUS_CARD, padx=14, pady=11,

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
            description_label = tk.Label(
                card, text=description, bg=_CARD, fg=_MUTED,
                font=("Segoe UI", 9), anchor="w", justify=tk.LEFT,
                wraplength=360,
            )
            description_label.pack(fill=tk.X, pady=(5, 12))
            card.bind(
                "<Configure>",
                lambda event, label=description_label: label.configure(
                    wraplength=max(150, min(360, event.width - 38))
                ),
                add="+",
            )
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
        beta_description = tk.Label(
            beta,
            text="All released Standard and Pro tools are available without a licence key or payment during beta. Pro Max is not part of this release.",
            bg=_CARD, fg=_FG, font=_FONT, wraplength=340,
            justify=tk.LEFT, anchor="w",
        )
        beta_description.pack(fill=tk.X)
        beta.bind(
            "<Configure>",
            lambda event: beta_description.configure(
                wraplength=max(150, min(340, event.width - 38))
            ),
            add="+",
        )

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


def main():
    root = tk.Tk()
    OpositeApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
