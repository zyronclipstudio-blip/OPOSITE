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
from tkinter import colorchooser, filedialog, messagebox, scrolledtext

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cli import handle_input  # noqa: E402
from gui.tools_panel import ToolsPanel, _add_paste_menu  # noqa: E402
from gui import theme  # noqa: E402
from oposite_mcp import pairing  # noqa: E402
from reporting.audit import run_audit  # noqa: E402
from reporting import history as history_mod  # noqa: E402
from reporting.health_score import compute_for_target  # noqa: E402
from guardian import guardian  # noqa: E402

try:
    from gui._version import APP_VERSION  # noqa: E402
except Exception:
    APP_VERSION = "dev"

_LATEST_RELEASE_API = "https://api.github.com/repos/zyronclipstudio-blip/OPOSITE/releases/latest"
_DOWNLOAD_PAGE = "https://oposite-production.up.railway.app/download/"

# When packaged with PyInstaller (--onefile), bundled data like the
# icon gets unpacked to a temp folder at sys._MEIPASS, not next to this
# file - fall back to that when present so the icon still loads in the
# built .exe, not just when running from source.
_APP_ROOT = getattr(sys, "_MEIPASS", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_ASSETS = os.path.join(_APP_ROOT, "assets")

# --- Theme: black, white and gold (matches the website), terminal-flavored
# but clearly its own app ---
_BG = "#0a0a08"
_PANEL = "#161512"
_FG = "#f3f1ea"
_GOLD = theme.get_accent()  # brand accent - title, prompt; user-pickable
_ACCENT = _GOLD           # kept as an alias so older references still work
_ACCENT_WARN = "#e0a63e"  # amber - warnings, prompts
_ACCENT_ERR = "#e06060"   # red - errors
_ACCENT_OK = "#3ec28f"    # green - success only
# Segoe UI (Windows' own clean system sans-serif) for all the actual
# interface chrome - buttons, labels, dialogs, headers - instead of a
# monospace font everywhere, which read as thin/dated. _MONO_FONT is
# kept separately for the few places where monospace genuinely matters:
# the terminal output itself and raw scan results, where columns and
# indentation need to actually line up.
_FONT = ("Segoe UI", 11)
_FONT_BOLD = ("Segoe UI", 11, "bold")
_MONO_FONT = ("Consolas", 11)
_MONO_FONT_BOLD = ("Consolas", 11, "bold")


class OpositeApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("OPOSITE")
        self.root.configure(bg=_BG)
        self.root.geometry("1060x640")
        self.root.minsize(760, 400)
        self._set_window_icon()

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
        self.root.after(900, self._maybe_setup_workspace)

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
        if hasattr(self, "_update_btn") and self._update_btn.winfo_exists():
            return  # already showing
        can_self_update = (
            isinstance(download_url, str) and bool(download_url)
            and isinstance(download_digest, str)
            and download_digest.startswith("sha256:")
            and len(download_digest) == 71
            and getattr(sys, "frozen", False)
        )
        label = (
            f"⬆  Update available ({latest_tag}) - tap to install it automatically"
            if can_self_update
            else f"⬆  Update available ({latest_tag}) - tap to get it"
        )
        action = (
            (lambda: self._start_self_update(download_url, latest_tag, download_digest))
            if can_self_update
            else (lambda: webbrowser.open(_DOWNLOAD_PAGE))
        )
        self._update_btn = tk.Button(
            self.root, text=label,
            font=("Segoe UI", 10, "bold"), bg=_ACCENT_OK, fg="#0a1a12",
            activebackground="#5fd6a8", relief=tk.FLAT, bd=0,
            padx=14, pady=8, cursor="hand2",
            command=action,
        )
        self._update_btn.pack(side=tk.TOP, fill=tk.X, after=self._header)

    def _start_self_update(self, download_url: str, latest_tag: str, download_digest: str):
        """
        Real one-tap update: download the new .exe, then hand off to a
        tiny batch script that waits for this process to fully exit
        (so the file isn't locked), swaps it in, and relaunches - no
        browser, no manual re-download, no remembering to delete old
        copies. Falls back to the browser download page if any step
        here fails, so a person is never stuck with a dead button.
        """
        if not messagebox.askyesno(
            "Update OPOSITE",
            f"Download and install {latest_tag} now? The app will close "
            "for a few seconds and reopen on its own once it's done.",
        ):
            return
        self._update_btn.configure(state=tk.DISABLED, text="Downloading update...")
        threading.Thread(
            target=self._self_update_worker, args=(download_url, latest_tag, download_digest), daemon=True,
        ).start()

    def _self_update_worker(self, download_url: str, latest_tag: str, download_digest: str):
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

            data = download_release_asset(download_url)
            if len(data) < 1_000_000:
                raise ValueError("Downloaded OPOSITE installer is too small to be valid.")
            verify_sha256_digest(data, download_digest)

            with open(installer_path, "xb") as installer_file:
                installer_file.write(data)

            script_contents = build_update_script(
                exe_dir,
                installer_path,
                backup_dir,
                os.getpid(),
                staging_parent=update_workspace,
            )
            with open(script_path, "w", encoding="utf-8-sig") as script_file:
                script_file.write(script_contents)

            # The handoff waits for OPOSITE to close, runs the same Windows
            # installer silently in the existing install path, checks that
            # the app and Inno uninstaller still launch, then removes its backup.
            startupinfo = None
            if hasattr(subprocess, "STARTUPINFO"):
                startupinfo = subprocess.STARTUPINFO()
                startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
                startupinfo.wShowWindow = 0

            subprocess.Popen(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-WindowStyle",
                    "Hidden",
                    "-File",
                    script_path,
                ],
                creationflags=(
                    getattr(subprocess, "CREATE_NO_WINDOW", 0)
                    | getattr(subprocess, "DETACHED_PROCESS", 0)
                ),
                startupinfo=startupinfo,
                close_fds=True,
            )
            handoff_started = True
            self.root.after(0, self.root.destroy)
        except Exception as e:
            if not handoff_started:
                if update_workspace and os.path.isdir(update_workspace):
                    shutil.rmtree(update_workspace, ignore_errors=True)
                if script_path and os.path.isfile(script_path):
                    try:
                        os.remove(script_path)
                    except OSError:
                        pass
            self.root.after(0, lambda error=e: self._self_update_failed(error))

    def _self_update_failed(self, error: Exception):
        messagebox.showerror(
            "Update failed",
            f"Couldn't install the update automatically ({error}).\n\n"
            "Opening the download page instead - you can grab it manually from there.",
        )
        webbrowser.open(_DOWNLOAD_PAGE)
        if hasattr(self, "_update_btn") and self._update_btn.winfo_exists():
            self._update_btn.configure(state=tk.NORMAL, text="⬆  Update available - tap to get it")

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
            "Every run will still ask you to confirm the target and is written to a "
            "local audit log - but that is there to help you stay inside your scope, "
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

    def _set_window_icon(self):
        # PNG works for iconphoto on Linux/macOS/Windows alike; the
        # packaged .exe additionally gets assets/icon.ico baked in at
        # build time (see build_exe.ps1 / the GitHub Actions workflow).
        try:
            icon_path = os.path.join(_ASSETS, "logo_192.png")
            if os.path.exists(icon_path):
                self._icon_img = tk.PhotoImage(file=icon_path)
                self.root.iconphoto(True, self._icon_img)
        except Exception:
            pass  # cosmetic only - never block the app over a missing icon

    def _build_layout(self):
        header = tk.Frame(self.root, bg=_PANEL, height=44)
        header.pack(fill=tk.X, side=tk.TOP)
        header.pack_propagate(False)
        self._header = header
        tk.Label(
            header, text="</> OPOSITE", bg=_PANEL, fg=_GOLD,
            font=("Segoe UI", 14, "bold"), padx=14,
        ).pack(side=tk.LEFT)
        tk.Label(
            header, text="plain-English security testing", bg=_PANEL, fg="#7a8699",
            font=("Segoe UI", 10),
        ).pack(side=tk.LEFT)
        tk.Button(
            header, text="Tools", font=("Segoe UI", 10, "bold"),
            bg=_GOLD, fg="#161200", activebackground="#ebcd78",
            relief=tk.FLAT, padx=12, command=self._open_tools_panel,
        ).pack(side=tk.RIGHT, padx=14)
        tk.Button(
            header, text="Connect", font=("Segoe UI", 10, "bold"),
            bg=_PANEL, fg=_GOLD, activebackground="#241f14",
            activeforeground=_GOLD, relief=tk.GROOVE, padx=9,
            command=self._open_connect_manager,
        ).pack(side=tk.RIGHT, padx=(0, 6))
        tk.Button(
            header, text="Workspace", font=("Segoe UI", 10, "bold"),
            bg=_PANEL, fg=_GOLD, activebackground="#241f14",
            activeforeground=_GOLD, relief=tk.GROOVE, padx=9,
            command=self._open_workspace_manager,
        ).pack(side=tk.RIGHT, padx=(0, 6))
        tk.Button(
            header, text="Not sure where to start?", font=("Segoe UI", 10, "bold"),
            bg=_PANEL, fg=_GOLD, activebackground="#241f14", activeforeground=_GOLD,
            relief=tk.GROOVE, padx=10, command=self._open_audit_wizard,
        ).pack(side=tk.RIGHT, padx=(0, 6))
        tk.Button(
            header, text="Scope", font=("Segoe UI", 10, "bold"),
            bg=_PANEL, fg=_GOLD, activebackground="#241f14", activeforeground=_GOLD,
            relief=tk.GROOVE, padx=10, command=self._open_scope_manager,
        ).pack(side=tk.RIGHT, padx=(0, 6))
        tk.Button(
            header, text="History", font=("Segoe UI", 10, "bold"),
            bg=_PANEL, fg=_GOLD, activebackground="#241f14", activeforeground=_GOLD,
            relief=tk.GROOVE, padx=10, command=self._open_history_search,
        ).pack(side=tk.RIGHT, padx=(0, 6))
        tk.Button(
            header, text="Dashboard", font=("Segoe UI", 10, "bold"),
            bg=_PANEL, fg=_GOLD, activebackground="#241f14", activeforeground=_GOLD,
            relief=tk.GROOVE, padx=10, command=self._open_dashboard,
        ).pack(side=tk.RIGHT, padx=(0, 6))
        tk.Button(
            header, text="⚙", font=("Segoe UI", 11, "bold"),
            bg=_PANEL, fg=_GOLD, activebackground="#241f14", activeforeground=_GOLD,
            relief=tk.GROOVE, padx=8, command=self._open_settings,
        ).pack(side=tk.RIGHT, padx=(0, 6))

        # The "what can I type" hint used to be the first line written
        # into the scrolling output below - which meant it scrolled out
        # of view (including the "OPOSITE" title itself) the moment
        # there was enough output to push it away. Pinning it here
        # instead of writing it into the scrolling buffer keeps it
        # permanently visible right at the top, under the header,
        # exactly where it always was - it just can't be scrolled away
        # anymore.
        banner_frame = tk.Frame(self.root, bg=_BG)
        banner_frame.pack(fill=tk.X, side=tk.TOP)
        tk.Label(
            banner_frame, text="OPOSITE - plain-English security testing",
            bg=_BG, fg=_ACCENT, font=_FONT_BOLD, anchor="w", padx=12,
        ).pack(fill=tk.X, side=tk.TOP, pady=(6, 0))
        tk.Label(
            banner_frame,
            text="Type 'help' for what you can ask, or 'authorize <target>' to get started.",
            bg=_BG, fg="#7a8699", font=_FONT, anchor="w", padx=12,
        ).pack(fill=tk.X, side=tk.TOP, pady=(0, 4))

        # The typing bar used to sit at the very bottom edge of the
        # window, like a normal terminal/chat input. Moved up here,
        # right under the banner, so it's immediately visible without
        # needing to look all the way down - the output area below it
        # still takes up all the remaining space.
        input_frame = tk.Frame(self.root, bg=_PANEL)
        input_frame.pack(fill=tk.X, side=tk.TOP)

        tk.Label(
            input_frame, text="oposite>", bg=_PANEL, fg=_ACCENT,
            font=_MONO_FONT_BOLD, padx=10,
        ).pack(side=tk.LEFT)

        self.entry = tk.Entry(
            input_frame, bg=_PANEL, fg=_FG, insertbackground=_FG,
            font=_MONO_FONT, borderwidth=0, highlightthickness=0,
        )
        self.entry.pack(fill=tk.X, expand=True, side=tk.LEFT, ipady=8, padx=(0, 10))
        self.entry.bind("<Return>", self._on_submit)
        _add_paste_menu(self.entry)
        self.entry.focus_set()

        self.status_var = tk.StringVar(value="")
        self.status_label = tk.Label(
            self.root, textvariable=self.status_var, bg=_PANEL, fg=_ACCENT_WARN,
            font=("Segoe UI", 9), anchor="w", padx=10,
        )
        # Not packed yet - only shown while something is actually running,
        # so it never adds clutter when idle.

        self.output = scrolledtext.ScrolledText(
            self.root, bg=_BG, fg=_FG, insertbackground=_FG,
            font=_MONO_FONT, wrap=tk.WORD, state=tk.DISABLED, borderwidth=0,
            padx=12, pady=10,
        )
        self.output.pack(fill=tk.BOTH, expand=True, padx=2, pady=(2, 0))

        self.output.tag_config("banner", foreground=_ACCENT, font=_MONO_FONT_BOLD)
        self.output.tag_config("error", foreground=_ACCENT_ERR)
        self.output.tag_config("warn", foreground=_ACCENT_WARN)
        self.output.tag_config("prompt_echo", foreground="#7a8699")

    def _write(self, text: str, tag: str = None):
        self.output.configure(state=tk.NORMAL)
        if tag:
            self.output.insert(tk.END, text + "\n", tag)
        else:
            self.output.insert(tk.END, text + "\n")
        self.output.see(tk.END)
        self.output.configure(state=tk.DISABLED)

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
            self.status_label.pack(fill=tk.X, side=tk.TOP, after=self.entry.master)
            self._animate_busy()
        else:
            self.status_label.pack_forget()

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
        win.bind("<Escape>", lambda _e: win.destroy())
        win.bind("<Alt-Left>", lambda _e: win.destroy())
        back_btn = tk.Button(
            win, text="←", font=("Segoe UI", 12, "bold"),
            bg=_PANEL, fg=_GOLD, activebackground="#241f14",
            activeforeground=_GOLD, relief=tk.FLAT, bd=0,
            width=2, command=win.destroy,
        )
        back_btn.place(x=6, y=6)

    def _open_tools_panel(self):
        # Reuse the existing Tools window instead of stacking a new one
        # on top every time the button is tapped - duplicate overlapping
        # windows is exactly what was making the app feel frozen before.
        existing = getattr(self, "_tools_panel", None)
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return
        self._tools_panel = ToolsPanel(
            self.root, self._confirm_install_callback, self._confirm_callback,
            log_fn=self._log_from_tools_panel,
        )

    def _log_from_tools_panel(self, text: str):
        # Tools panel runs its scans on its own worker thread, so this
        # can be called from off the main thread - hop onto the main
        # thread the same way the terminal's own output already does,
        # instead of touching the Text widget directly from elsewhere.
        self.root.after(0, lambda: self._write(text))

    def _maybe_setup_workspace(self):
        if theme.get_workspace_path():
            return
        if not messagebox.askyesno(
            "OPOSITE - local workspace",
            "Choose a local project folder for code scans and development tools? "
            "Files stay on this PC and are not uploaded by the desktop app.",
        ):
            return
        self._open_workspace_manager()

    def _open_workspace_manager(self):
        existing = getattr(self, "_workspace_win", None)
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return
        win = tk.Toplevel(self.root)
        self._workspace_win = win
        win.title("OPOSITE - local workspace")
        win.configure(bg=_PANEL)
        win.geometry("620x250")
        win.transient(self.root)
        self._add_exit_controls(win)

        tk.Label(
            win, text="Local project workspace", bg=_PANEL, fg=_GOLD,
            font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=18, pady=(18, 4))
        tk.Label(
            win,
            text="Choose the project folder OPOSITE should use by default for local code, "
                 "infrastructure, and dependency checks. OPOSITE does not upload this folder.",
            bg=_PANEL, fg="#9a9484", font=( "Segoe UI", 9),
            wraplength=570, justify=tk.LEFT, anchor="w",
        ).pack(fill=tk.X, padx=18, pady=(0, 12))

        path_var = tk.StringVar(value=theme.get_workspace_path() or "Not configured")
        tk.Label(
            win, textvariable=path_var, bg=_BG, fg=_FG, font=("Consolas", 9),
            anchor="w", wraplength=570, justify=tk.LEFT, padx=10, pady=10,
        ).pack(fill=tk.X, padx=18)

        def choose_folder():
            current = theme.get_workspace_path() or os.path.expanduser("~")
            selected = filedialog.askdirectory(
                title="Choose OPOSITE workspace folder",
                initialdir=current,
                mustexist=True,
            )
            if not selected:
                return
            try:
                saved = theme.set_workspace_path(selected)
                path_var.set(saved)
                messagebox.showinfo("Workspace saved", "OPOSITE's local workspace has been updated.", parent=win)
            except Exception as exc:
                messagebox.showerror("Workspace not saved", str(exc), parent=win)

        def create_default():
            documents = os.path.join(os.path.expanduser("~"), "Documents")
            os.makedirs(documents, exist_ok=True)
            candidate = os.path.join(documents, "OPOSITE Workspace")
            os.makedirs(candidate, exist_ok=True)
            try:
                path_var.set(theme.set_workspace_path(candidate))
                messagebox.showinfo("Workspace created", f"Created and selected:\n{candidate}", parent=win)
            except Exception as exc:
                messagebox.showerror("Workspace not saved", str(exc), parent=win)

        def open_folder():
            folder = theme.get_workspace_path()
            if not folder:
                messagebox.showinfo("Workspace", "Choose or create a workspace folder first.", parent=win)
                return
            try:
                if platform.system() == "Windows":
                    os.startfile(folder)
                else:
                    webbrowser.open("file://" + folder.replace(os.sep, "/"))
            except Exception as exc:
                messagebox.showerror("Could not open folder", str(exc), parent=win)

        buttons = tk.Frame(win, bg=_PANEL)
        buttons.pack(fill=tk.X, padx=18, pady=16)
        tk.Button(
            buttons, text="Choose folder...", font=_FONT, bg=_GOLD, fg="#161200",
            activebackground="#ebcd78", relief=tk.FLAT, padx=10,
            command=choose_folder,
        ).pack(side=tk.LEFT)
        tk.Button(
            buttons, text="Create Documents workspace", font=_FONT, bg=_BG, fg=_FG,
            activebackground="#241f14", relief=tk.GROOVE, padx=10,
            command=create_default,
        ).pack(side=tk.LEFT, padx=8)
        tk.Button(
            buttons, text="Open folder", font=_FONT, bg=_BG, fg=_GOLD,
            relief=tk.GROOVE, padx=10, command=open_folder,
        ).pack(side=tk.RIGHT)

    def _open_connect_manager(self):
        existing = getattr(self, "_connect_win", None)
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return
        win = tk.Toplevel(self.root)
        self._connect_win = win
        win.title("OPOSITE - local AI connections")
        win.configure(bg=_PANEL)
        win.geometry("720x560")
        win.minsize(620, 460)
        win.transient(self.root)
        self._add_exit_controls(win)

        tk.Label(
            win, text="Connect an AI client to this PC", bg=_PANEL, fg=_GOLD,
            font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=18, pady=(18, 4))
        tk.Label(
            win,
            text="This manages the local OPOSITE MCP server. Pairing codes are single-use and "
                 "expire automatically. Connected clients still need OPOSITE approvals for actions.",
            bg=_PANEL, fg="#9a9484", font=("Segoe UI", 9), wraplength=670,
            justify=tk.LEFT, anchor="w",
        ).pack(fill=tk.X, padx=18, pady=(0, 12))

        issue_frame = tk.LabelFrame(
            win, text="Pair a new client", bg=_PANEL, fg=_GOLD_SOFT,
            font=_FONT_BOLD, padx=10, pady=8,
        )
        issue_frame.pack(fill=tk.X, padx=18, pady=(0, 12))
        name_var = tk.StringVar(value="My AI client")
        ttl_var = tk.StringVar(value="300")
        tk.Label(issue_frame, text="Client label", bg=_PANEL, fg=_FG, font=_FONT).grid(row=0, column=0, sticky="w")
        tk.Entry(issue_frame, textvariable=name_var, bg=_BG, fg=_FG, insertbackground=_FG,
                 font=_FONT, relief=tk.FLAT, width=24).grid(row=1, column=0, sticky="ew", padx=(0, 10), pady=(3, 8))
        tk.Label(issue_frame, text="Expires in seconds (30-900)", bg=_PANEL, fg=_FG, font=_FONT).grid(row=0, column=1, sticky="w")
        tk.Entry(issue_frame, textvariable=ttl_var, bg=_BG, fg=_FG, insertbackground=_FG,
                 font=_FONT, relief=tk.FLAT, width=12).grid(row=1, column=1, sticky="w", padx=(0, 10), pady=(3, 8))
        issue_frame.grid_columnconfigure(0, weight=1)
        code_var = tk.StringVar(value="")
        code_entry = tk.Entry(
            issue_frame, textvariable=code_var, state="readonly", readonlybackground=_BG,
            fg=_GOLD, font=("Consolas", 10), relief=tk.FLAT,
        )
        allow_active_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            issue_frame,
            text="Allow active/intrusive scans (still requires one-time approval per exact action)",
            variable=allow_active_var,
            bg=_PANEL, fg=_FG, selectcolor=_BG, activebackground=_PANEL,
            activeforeground=_FG, font=("Segoe UI", 9),
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(0, 6))
        code_entry.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(2, 4))

        def generate_code():
            try:
                code = pairing.issue_code(name_var.get(), int(ttl_var.get()))
                code_var.set(code)
                win.clipboard_clear()
                win.clipboard_append(code)
                code_entry.selection_range(0, tk.END)
                allow_active_flag = " --allow-active" if allow_active_var.get() else ""
                if getattr(sys, "frozen", False):
                    pair_exe = os.path.join(os.path.dirname(sys.executable), "OPOSITE-MCP-Pair.exe")
                    authorize_command = f'"{pair_exe}" authorize "{code}" --client-format generic{allow_active_flag}'
                else:
                    authorize_command = (
                        f'"{sys.executable}" -m oposite_mcp.pairing '
                        f'authorize "{code}" --client-format generic{allow_active_flag}'
                    )
                messagebox.showinfo(
                    "Pairing code created",
                    "A one-time code was copied. Run this command on the same Windows PC in a terminal, "
                    "then copy the configuration it prints into your AI client's MCP settings:\n\n"
                    + authorize_command
                    + "\n\nThe code can be used once and expires automatically. Revoke the client here if its token is exposed.",
                    parent=win,
                )
                refresh_clients()
            except Exception as exc:
                messagebox.showerror("Could not create pairing code", str(exc), parent=win)

        tk.Button(
            issue_frame, text="Generate and copy code", font=_FONT_BOLD, bg=_GOLD,
            fg="#161200", activebackground="#ebcd78", relief=tk.FLAT,
            command=generate_code,
        ).grid(row=4, column=0, sticky="w", pady=(6, 0))

        clients_frame = tk.LabelFrame(
            win, text="Connected clients", bg=_PANEL, fg=_GOLD_SOFT,
            font=_FONT_BOLD, padx=10, pady=8,
        )
        clients_frame.pack(fill=tk.BOTH, expand=True, padx=18, pady=(0, 12))
        listbox = tk.Listbox(
            clients_frame, bg=_BG, fg=_FG, selectbackground=_GOLD,
            selectforeground="#161200", font=("Consolas", 9), borderwidth=0,
            highlightthickness=1, highlightbackground="#2b2419",
        )
        listbox.pack(fill=tk.BOTH, expand=True)
        client_records = []

        def refresh_clients():
            nonlocal client_records
            client_records = pairing.list_clients()
            listbox.delete(0, tk.END)
            for record in client_records:
                permissions = ", ".join(record.get("allowed_tools", [])) or "(none)"
                listbox.insert(
                    tk.END,
                    f"{record.get('label', 'Unknown')}  |  {record.get('status', 'unknown')}  |  {permissions}",
                )

        permissions_var = tk.StringVar(value="")
        tk.Label(
            clients_frame, text="Selected client's allowed tools (comma-separated, or * for all):",
            bg=_PANEL, fg=_FG, font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(8, 3))
        permissions_entry = tk.Entry(
            clients_frame, textvariable=permissions_var, bg=_BG, fg=_FG,
            insertbackground=_FG, font=_FONT, relief=tk.FLAT,
        )
        permissions_entry.pack(fill=tk.X, pady=(0, 8))

        def selected_record():
            selection = listbox.curselection()
            if not selection or selection[0] >= len(client_records):
                return None
            return client_records[selection[0]]

        def select_client(_event=None):
            record = selected_record()
            permissions_var.set(", ".join(record.get("allowed_tools", [])) if record else "")

        def save_permissions():
            record = selected_record()
            if not record:
                messagebox.showinfo("Client permissions", "Select a connected client first.", parent=win)
                return
            try:
                allowed = pairing.set_client_tools(record["client_id"], permissions_var.get())
                permissions_var.set(", ".join(allowed))
                refresh_clients()
                messagebox.showinfo("Permissions saved", "Client permissions were updated.", parent=win)
            except Exception as exc:
                messagebox.showerror("Permissions not saved", str(exc), parent=win)

        def revoke_client():
            record = selected_record()
            if not record:
                messagebox.showinfo("Revoke client", "Select a connected client first.", parent=win)
                return
            if record.get("status") == "revoked":
                return
            if not messagebox.askyesno(
                "Revoke client",
                f"Revoke access for {record.get('label', 'this client')}? Its local token will stop working immediately.",
                parent=win,
            ):
                return
            try:
                pairing.revoke_client(record["client_id"])
                refresh_clients()
                permissions_var.set("")
                messagebox.showinfo("Client revoked", "This client's access has been revoked.", parent=win)
            except Exception as exc:
                messagebox.showerror("Could not revoke client", str(exc), parent=win)

        listbox.bind("<<ListboxSelect>>", select_client)
        client_buttons = tk.Frame(clients_frame, bg=_PANEL)
        client_buttons.pack(fill=tk.X)
        tk.Button(
            client_buttons, text="Save permissions", font=_FONT, bg=_GOLD, fg="#161200",
            relief=tk.FLAT, command=save_permissions,
        ).pack(side=tk.LEFT)
        tk.Button(
            client_buttons, text="Revoke selected", font=_FONT, bg=_BG, fg=_ACCENT_ERR,
            relief=tk.GROOVE, command=revoke_client,
        ).pack(side=tk.LEFT, padx=8)
        tk.Button(
            client_buttons, text="Refresh", font=_FONT, bg=_BG, fg=_FG,
            relief=tk.GROOVE, command=refresh_clients,
        ).pack(side=tk.RIGHT)
        refresh_clients()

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
            bg=_PANEL, fg="#9a9484", font=("Segoe UI", 9), anchor="w",
        ).pack(fill=tk.X, padx=16)

        recents = theme.get_recent_targets()
        target_entry = tk.Entry(
            win, bg="#0a0a08", fg=_FG, insertbackground=_FG,
            font=_FONT, borderwidth=0, highlightthickness=1,
            highlightbackground="#2b2419", highlightcolor=_GOLD,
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
            bg=_PANEL, fg="#9a9484", font=("Segoe UI", 9), anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(4, 2))
        kind_var = tk.StringVar(value="Not sure")
        kind_menu = tk.OptionMenu(win, kind_var, "Not sure", "WordPress", "An API", "Plain website")
        kind_menu.configure(bg=_PANEL, fg=_FG, highlightthickness=0, font=("Segoe UI", 9))
        kind_menu.pack(fill=tk.X, padx=16, pady=(0, 10))
        kind_hint_label = tk.Label(
            win, text="", bg=_PANEL, fg="#9a9484",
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
            win, text="", bg=_PANEL, fg="#e0a63e", font=("Segoe UI", 9),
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
            font=_FONT_BOLD, bg=_GOLD, fg="#161200", activebackground="#ebcd78",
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
        existing = getattr(self, "_scope_win", None)
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return
        win = tk.Toplevel(self.root)
        self._scope_win = win
        win.title("OPOSITE - authorized targets")
        win.configure(bg=_PANEL)
        win.geometry("420x380")
        win.transient(self.root)
        self._add_exit_controls(win)

        tk.Label(
            win, text="Authorized targets", bg=_PANEL, fg=_FG,
            font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=14, pady=(14, 2))
        tk.Label(
            win, text="Only domains/URLs listed here can be scanned - this is Guardian's hard gate.",
            bg=_PANEL, fg="#9a9484", font=("Segoe UI", 9), anchor="w", justify=tk.LEFT,
            wraplength=390,
        ).pack(fill=tk.X, padx=14, pady=(0, 10))

        list_frame = tk.Frame(win, bg=_PANEL)
        list_frame.pack(fill=tk.BOTH, expand=True, padx=14)
        listbox = tk.Listbox(
            list_frame, bg=_BG, fg=_FG, selectbackground=_GOLD,
            selectforeground="#161200", font=_FONT, borderwidth=0,
            highlightthickness=1, highlightbackground="#2b2419",
        )
        listbox.pack(fill=tk.BOTH, expand=True)

        def refresh():
            listbox.delete(0, tk.END)
            for t in guardian.load_scope():
                listbox.insert(tk.END, t)

        refresh()

        add_row = tk.Frame(win, bg=_PANEL)
        add_row.pack(fill=tk.X, padx=14, pady=10)
        add_entry = tk.Entry(
            add_row, bg=_BG, fg=_FG, insertbackground=_FG, font=_FONT,
            borderwidth=0, highlightthickness=1, highlightbackground="#2b2419",
            highlightcolor=_GOLD,
        )
        add_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)
        _add_paste_menu(add_entry)

        def add_target():
            target = add_entry.get().strip()
            if target:
                guardian.add_to_scope(target)
                add_entry.delete(0, tk.END)
                refresh()

        tk.Button(
            add_row, text="Add", font=_FONT_BOLD, bg=_GOLD, fg="#161200",
            activebackground="#ebcd78", relief=tk.FLAT, padx=12,
            command=add_target,
        ).pack(side=tk.LEFT, padx=(8, 0))
        add_entry.bind("<Return>", lambda _e: add_target())

        def remove_selected():
            sel = listbox.curselection()
            if not sel:
                return
            target = listbox.get(sel[0])
            guardian.remove_from_scope(target)
            refresh()

        btn_row = tk.Frame(win, bg=_PANEL)
        btn_row.pack(pady=(0, 14))
        tk.Button(
            btn_row, text="Remove selected", font=_FONT, bg=_PANEL, fg=_ACCENT_ERR,
            activebackground="#241f14", relief=tk.GROOVE, padx=10, pady=6,
            command=remove_selected,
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
            activebackground="#241f14", relief=tk.GROOVE, padx=10, pady=6,
            command=schedule_selected,
        ).pack(side=tk.LEFT)

    def _open_history_search(self):
        # "Show me everything I ran against this domain" without
        # scrolling the whole log by hand.
        existing = getattr(self, "_history_win", None)
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return
        win = tk.Toplevel(self.root)
        self._history_win = win
        win.title("OPOSITE - history")
        win.configure(bg=_PANEL)
        win.geometry("560x420")
        win.transient(self.root)
        self._add_exit_controls(win)

        search_row = tk.Frame(win, bg=_PANEL)
        search_row.pack(fill=tk.X, padx=14, pady=14)
        tk.Label(
            search_row, text="Search:", bg=_PANEL, fg=_FG, font=_FONT_BOLD,
        ).pack(side=tk.LEFT, padx=(0, 8))
        search_var = tk.StringVar()
        search_entry = tk.Entry(
            search_row, textvariable=search_var, bg=_BG, fg=_FG,
            insertbackground=_FG, font=_FONT, borderwidth=0,
            highlightthickness=1, highlightbackground="#2b2419",
            highlightcolor=_GOLD,
        )
        search_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5)
        search_entry.focus_set()
        _add_paste_menu(search_entry)

        results = scrolledtext.ScrolledText(
            win, bg=_BG, fg=_FG, font=_MONO_FONT, wrap=tk.WORD,
            state=tk.DISABLED, borderwidth=0, padx=10, pady=10,
        )
        results.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 14))

        def render(entries):
            results.configure(state=tk.NORMAL)
            results.delete("1.0", tk.END)
            if not entries:
                results.insert(tk.END, "Nothing matches yet.")
            else:
                for e in entries:
                    ts = e["timestamp"].split("T")[0]
                    marker = {
                        "completed": "done", "blocked": "blocked by Guardian",
                        "cancelled": "cancelled", "error": "error",
                    }.get(e["outcome"], e["outcome"])
                    line = f"[{ts}] {e['tool']} -> {e['target']}  ({marker})\n"
                    if e.get("summary"):
                        line += f"      {e['summary']}\n"
                    results.insert(tk.END, line)
            results.configure(state=tk.DISABLED)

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
            win, text="Compare latest two runs", font=_FONT,
            bg=_PANEL, fg=_GOLD, activebackground="#241f14",
            relief=tk.GROOVE, padx=10, pady=4, command=compare_latest_two,
        ).pack(padx=14, pady=(0, 10), anchor="w")

        search_var.trace_add("write", do_search)
        do_search()

    def _open_dashboard(self):
        # One screen, worst-first: every authorized target's health
        # score in one place, instead of running "health" on each one
        # separately and holding the numbers in your head.
        existing = getattr(self, "_dashboard_win", None)
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return
        win = tk.Toplevel(self.root)
        self._dashboard_win = win
        win.title("OPOSITE - dashboard")
        win.configure(bg=_PANEL)
        win.geometry("520x420")
        win.transient(self.root)
        self._add_exit_controls(win)

        tk.Label(
            win, text="Health across every authorized target", bg=_PANEL,
            fg=_FG, font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=14, pady=(14, 10))

        box = scrolledtext.ScrolledText(
            win, bg=_BG, fg=_FG, font=_MONO_FONT, wrap=tk.WORD,
            state=tk.DISABLED, borderwidth=0, padx=10, pady=10,
        )
        box.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 14))

        targets = guardian.load_scope()
        box.configure(state=tk.NORMAL)
        if not targets:
            box.insert(tk.END, "No authorized targets yet - add one from Scope.")
        else:
            scored = [(t, compute_for_target(t)) for t in targets]
            # Worst (lowest score) first - that's the one that needs
            # attention, so it shouldn't be buried at the bottom.
            scored.sort(key=lambda pair: pair[1].score)
            for target, hs in scored:
                box.insert(tk.END, f"{target}\n", "target")
                if hs.scans_run == 0:
                    box.insert(tk.END, f"  Not scanned yet - {hs.note}\n\n")
                else:
                    box.insert(
                        tk.END,
                        f"  Grade {hs.grade}  ({hs.score}/100) - "
                        f"{hs.total_findings} finding(s) across {hs.scans_run} scan(s)\n\n",
                    )
        box.tag_config("target", foreground=_GOLD, font=_MONO_FONT_BOLD)
        box.configure(state=tk.DISABLED)

    def _open_settings(self):
        # Theme picker (#16), beginner-mode reminder, and report export
        # (#5) in one place, since none of these need their own
        # top-level button clutter.
        existing = getattr(self, "_settings_win", None)
        if existing is not None and existing.winfo_exists():
            existing.deiconify()
            existing.lift()
            existing.focus_force()
            return
        win = tk.Toplevel(self.root)
        self._settings_win = win
        win.title("OPOSITE - settings")
        win.configure(bg=_PANEL)
        win.geometry("420x380")
        win.transient(self.root)
        self._add_exit_controls(win)

        tk.Label(
            win, text="Accent color", bg=_PANEL, fg=_FG, font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(16, 6))

        swatch_row = tk.Frame(win, bg=_PANEL)
        swatch_row.pack(fill=tk.X, padx=16)

        def choose_preset(hex_value):
            theme.set_accent(hex_value)
            messagebox.showinfo(
                "Accent color", "Saved - restart OPOSITE for the new color to take effect.",
            )

        for name, hex_value in theme.PRESETS.items():
            tk.Button(
                swatch_row, text="  ", bg=hex_value, relief=tk.FLAT, width=3,
                command=lambda h=hex_value: choose_preset(h),
            ).pack(side=tk.LEFT, padx=4)

        def choose_custom():
            _rgb, hex_value = colorchooser.askcolor(title="Pick a custom accent color")
            if hex_value:
                choose_preset(hex_value)

        tk.Button(
            win, text="Custom color...", font=_FONT, bg=_BG, fg=_FG,
            relief=tk.GROOVE, command=choose_custom,
        ).pack(padx=16, pady=(10, 20), anchor="w")

        tk.Label(
            win, text="Export a report", bg=_PANEL, fg=_FG, font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(0, 6))
        tk.Label(
            win, text="A clean, shareable write-up of everything OPOSITE has "
                 "run so far - useful for a bounty submission or a client.",
            bg=_PANEL, fg="#9a9484", font=("Segoe UI", 9), wraplength=380,
            justify=tk.LEFT, anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(0, 10))
        tk.Button(
            win, text="Save report as...", font=_FONT_BOLD, bg=_GOLD, fg="#161200",
            activebackground="#ebcd78", relief=tk.FLAT, padx=12, pady=6,
            command=self._export_report,
        ).pack(padx=16, anchor="w")

        tk.Label(
            win, text="\"Explain more\" (beginner mode) lives inside the Tools "
                 "panel's header, next to Glossary.",
            bg=_PANEL, fg="#9a9484", font=("Segoe UI", 9), wraplength=380,
            justify=tk.LEFT, anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(24, 0))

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
        try:
            handle_input(
                text,
                confirm_callback=self._confirm_callback,
                confirm_install_callback=self._confirm_install_callback,
            )
        except Exception as e:
            buf.write(f"\nSomething went wrong running that: {e}\n")
        finally:
            sys.stdout = old_stdout

        self._work_queue.put(("output", buf.getvalue()))

    def _drain_queue(self):
        try:
            while True:
                kind, payload = self._work_queue.get_nowait()
                if kind == "output":
                    self._write(payload)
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
