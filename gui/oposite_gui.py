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
from engine.workflows import recommend_next_steps  # noqa: E402
from gui.tools_panel import ToolsPanel, _add_paste_menu  # noqa: E402
from gui import theme  # noqa: E402
from gui import licensing  # noqa: E402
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
_BG = "#090a08"
_PANEL = "#14140f"
_FG = "#f5f2e8"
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
        self.root.geometry("1120x720")
        self.root.minsize(860, 540)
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
        header = tk.Frame(
            self.root, bg=_PANEL, height=50, highlightthickness=1,
            highlightbackground="#29271f",
        )
        header.pack(fill=tk.X, side=tk.TOP)
        header.pack_propagate(False)
        self._header = header
        try:
            if hasattr(self, "_icon_img"):
                self._brand_mark = self._icon_img.subsample(7, 7)
                tk.Label(header, image=self._brand_mark, bg=_PANEL).pack(
                    side=tk.LEFT, padx=(14, 7), pady=6
                )
        except Exception:
            pass
        tk.Label(
            header, text="OPOSITE", bg=_PANEL, fg=_GOLD,
            font=("Segoe UI", 14, "bold"), padx=4,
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
            self.root, bg=_PANEL, fg=_FG, insertbackground=_FG,
            font=_MONO_FONT, wrap=tk.WORD, state=tk.DISABLED, borderwidth=0,
            highlightthickness=1, highlightbackground="#29271f",
            padx=16, pady=14,
        )
        self.output.pack(fill=tk.BOTH, expand=True, padx=10, pady=(8, 8))

        self.output.tag_config("banner", foreground=_ACCENT, font=_MONO_FONT_BOLD)
        self.output.tag_config("error", foreground=_ACCENT_ERR)
        self.output.tag_config("warn", foreground=_ACCENT_WARN)
        self.output.tag_config("prompt_echo", foreground="#8c877a")
        self._recommendation_frame = tk.Frame(
            self.root, bg=_PANEL, highlightthickness=1,
            highlightbackground="#29271f",
        )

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
            card = tk.Frame(frame, bg="#1a1913", padx=10, pady=7)
            card.pack(fill=tk.X, padx=8, pady=3)
            tk.Label(
                card, text=action.title, bg="#1a1913", fg=_FG,
                font=("Segoe UI", 10, "bold"), anchor="w",
            ).pack(fill=tk.X)
            row = tk.Frame(card, bg="#1a1913")
            row.pack(fill=tk.X, pady=(2, 0))
            tk.Label(
                row, text=action.reason, bg="#1a1913", fg="#aaa38f",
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
            run_command_fn=self._run_suggested_command,
        )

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
        win.geometry("440x540")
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
        ).pack(padx=16, pady=(10, 14), anchor="w")

        tk.Label(
            win, text="Pro license key", bg=_PANEL, fg=_FG,
            font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(0, 5))
        tk.Label(
            win, text="Paste a Pro key issued by OPOSITE, then verify it.",
            bg=_PANEL, fg="#9a9484", font=("Segoe UI", 9),
            wraplength=400, justify=tk.LEFT, anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(0, 7))

        license_var = tk.StringVar(value=theme.get_license_key())
        license_entry = tk.Entry(
            win, textvariable=license_var, show="*", font=_FONT,
            bg="#0d0d0a", fg=_FG, insertbackground=_FG, relief=tk.GROOVE,
        )
        license_entry.pack(fill=tk.X, padx=16, pady=(0, 8))

        def verify_license():
            license_key = license_var.get().strip()
            if not license_key:
                messagebox.showerror(
                    "Pro license", "Enter your license key first.", parent=win,
                )
                return
            verify_btn.configure(state=tk.DISABLED, text="Verifying...")

            def check_key():
                ok, message = licensing.verify_key(license_key)

                def finish_check():
                    if win.winfo_exists():
                        verify_btn.configure(state=tk.NORMAL, text="Verify key")
                    if ok:
                        panel = getattr(self, "_tools_panel", None)
                        if panel is not None:
                            try:
                                if panel.winfo_exists():
                                    panel.destroy()
                            except Exception:
                                pass
                            self._tools_panel = None
                        messagebox.showinfo("Pro license", message, parent=self.root)
                    else:
                        messagebox.showerror("Pro license", message, parent=self.root)

                self.root.after(0, finish_check)

            threading.Thread(target=check_key, daemon=True).start()

        verify_btn = tk.Button(
            win, text="Verify key", font=_FONT_BOLD, bg=_GOLD, fg="#161200",
            activebackground="#ebcd78", relief=tk.FLAT, padx=12, pady=5,
            command=verify_license,
        )
        verify_btn.pack(padx=16, anchor="w", pady=(0, 16))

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
