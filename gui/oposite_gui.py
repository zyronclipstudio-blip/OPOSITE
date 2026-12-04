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
import os
import json
import queue
import threading
import urllib.request
import webbrowser
import tkinter as tk
from tkinter import messagebox, scrolledtext

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cli import handle_input  # noqa: E402
from gui.tools_panel import ToolsPanel  # noqa: E402
from reporting.audit import run_audit  # noqa: E402

try:
    from gui._version import APP_VERSION  # noqa: E402
except Exception:
    APP_VERSION = "dev"

_LATEST_RELEASE_API = "https://api.github.com/repos/zyronclipstudio-blip/OPOSITE/releases/latest"
_DOWNLOAD_PAGE = "https://oposite-site.vercel.app/download"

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
_GOLD = "#d4af37"         # brand accent - title, prompt
_ACCENT = "#d4af37"       # kept as an alias so older references still work
_ACCENT_WARN = "#e0a63e"  # amber - warnings, prompts
_ACCENT_ERR = "#e06060"   # red - errors
_ACCENT_OK = "#3ec28f"    # green - success only
_FONT = ("Consolas", 11)
_FONT_BOLD = ("Consolas", 11, "bold")


class OpositeApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("OPOSITE")
        self.root.configure(bg=_BG)
        self.root.geometry("900x620")
        self.root.minsize(640, 400)
        self._set_window_icon()

        self._build_layout()
        self._print_banner()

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

    def _check_for_update(self):
        thread = threading.Thread(target=self._check_for_update_worker, daemon=True)
        thread.start()

    def _check_for_update_worker(self):
        try:
            req = urllib.request.Request(
                _LATEST_RELEASE_API, headers={"Accept": "application/vnd.github+json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            latest_tag = data.get("tag_name", "")
        except Exception:
            return  # no network, or GitHub unreachable - just skip quietly

        if latest_tag and latest_tag != APP_VERSION:
            self.root.after(0, lambda: self._show_update_available(latest_tag))

    def _show_update_available(self, latest_tag: str):
        if hasattr(self, "_update_btn") and self._update_btn.winfo_exists():
            return  # already showing
        self._update_btn = tk.Button(
            self.root, text=f"Update available ({latest_tag}) - tap to get it",
            font=("Consolas", 9, "bold"), bg=_ACCENT_OK, fg="#0a1a12",
            activebackground="#5fd6a8", relief=tk.FLAT, padx=10, pady=4,
            command=lambda: webbrowser.open(_DOWNLOAD_PAGE),
        )
        self._update_btn.pack(side=tk.BOTTOM, fill=tk.X, before=self.entry.master)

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
        tk.Label(
            header, text="</> OPOSITE", bg=_PANEL, fg=_GOLD,
            font=("Consolas", 14, "bold"), padx=14,
        ).pack(side=tk.LEFT)
        tk.Label(
            header, text="plain-English security testing", bg=_PANEL, fg="#7a8699",
            font=("Consolas", 10),
        ).pack(side=tk.LEFT)
        tk.Button(
            header, text="Tools", font=("Consolas", 10, "bold"),
            bg=_GOLD, fg="#161200", activebackground="#ebcd78",
            relief=tk.FLAT, padx=12, command=self._open_tools_panel,
        ).pack(side=tk.RIGHT, padx=14)
        tk.Button(
            header, text="Not sure where to start?", font=("Consolas", 10, "bold"),
            bg=_PANEL, fg=_GOLD, activebackground="#241f14", activeforeground=_GOLD,
            relief=tk.GROOVE, padx=10, command=self._open_audit_wizard,
        ).pack(side=tk.RIGHT, padx=(0, 6))

        self.output = scrolledtext.ScrolledText(
            self.root, bg=_BG, fg=_FG, insertbackground=_FG,
            font=_FONT, wrap=tk.WORD, state=tk.DISABLED, borderwidth=0,
            padx=12, pady=10,
        )
        self.output.pack(fill=tk.BOTH, expand=True, padx=2, pady=(2, 0))

        self.output.tag_config("banner", foreground=_ACCENT, font=_FONT_BOLD)
        self.output.tag_config("error", foreground=_ACCENT_ERR)
        self.output.tag_config("warn", foreground=_ACCENT_WARN)
        self.output.tag_config("prompt_echo", foreground="#7a8699")

        input_frame = tk.Frame(self.root, bg=_PANEL)
        input_frame.pack(fill=tk.X, side=tk.BOTTOM)

        tk.Label(
            input_frame, text="oposite>", bg=_PANEL, fg=_ACCENT,
            font=_FONT_BOLD, padx=10,
        ).pack(side=tk.LEFT)

        self.entry = tk.Entry(
            input_frame, bg=_PANEL, fg=_FG, insertbackground=_FG,
            font=_FONT, borderwidth=0, highlightthickness=0,
        )
        self.entry.pack(fill=tk.X, expand=True, side=tk.LEFT, ipady=8, padx=(0, 10))
        self.entry.bind("<Return>", self._on_submit)
        self.entry.focus_set()

    def _print_banner(self):
        self._write(
            "OPOSITE - plain-English security testing\n"
            "Type 'help' for what you can ask, or 'authorize <target>' to get started.\n",
            tag="banner",
        )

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

    def _confirm_callback(self, intent) -> bool:
        return self._confirm_dialog(
            f"{intent.description}\n\nProceed with this operation?"
        )

    def _confirm_install_callback(self, prompt_text: str) -> bool:
        return self._confirm_dialog(prompt_text.strip())

    def _open_tools_panel(self):
        ToolsPanel(self.root, self._confirm_install_callback, self._confirm_callback)

    def _open_audit_wizard(self):
        # Like a mechanic reaching for the right tool for the job instead
        # of guessing - this asks two quick questions, then runs a
        # sensible, pre-ordered bundle of tools for the target, instead
        # of making someone pick blind from the full tools list.
        win = tk.Toplevel(self.root)
        win.title("OPOSITE - not sure where to start?")
        win.configure(bg=_PANEL)
        win.geometry("460x360")
        win.transient(self.root)
        win.grab_set()

        tk.Label(
            win, text="What are you checking?", bg=_PANEL, fg=_FG,
            font=_FONT_BOLD, anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(16, 4))
        tk.Label(
            win, text="A domain or URL you own or have permission to test.",
            bg=_PANEL, fg="#9a9484", font=("Consolas", 9), anchor="w",
        ).pack(fill=tk.X, padx=16)

        target_entry = tk.Entry(
            win, bg="#0a0a08", fg=_FG, insertbackground=_FG,
            font=_FONT, borderwidth=0, highlightthickness=1,
            highlightbackground="#2b2419", highlightcolor=_GOLD,
        )
        target_entry.pack(fill=tk.X, padx=16, pady=(8, 16), ipady=6)
        target_entry.focus_set()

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
                font=("Consolas", 9), anchor="w", justify=tk.LEFT,
                wraplength=420,
            ).pack(fill=tk.X, padx=16, pady=2)

        status_label = tk.Label(
            win, text="", bg=_PANEL, fg="#e0a63e", font=("Consolas", 9),
            anchor="w", justify=tk.LEFT, wraplength=420,
        )
        status_label.pack(fill=tk.X, padx=16, pady=(10, 0))

        def start():
            target = target_entry.get().strip()
            if not target:
                status_label.configure(text="Enter a domain or URL first.")
                return
            depth = depth_var.get()
            win.destroy()
            self._write(
                f"\noposite> audit {target} ({depth})", tag="prompt_echo",
            )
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
        except queue.Empty:
            pass
        self.root.after(80, self._drain_queue)


def main():
    root = tk.Tk()
    OpositeApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
