"""Workspace selection and storage paths for the OPOSITE desktop app."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog

WORKSPACE_DIRS = (
    "Tools", "Tools/src", "Tools/packages/python", "Standard", "Pro",
    "Pro-Max", "Projects", "Downloads", "Workspaces", "Logs", "Cache",
    "Backups", "Config",
)


def config_path() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".config")
    return base / "OPOSITE" / "workspace.json"


def validate_folder_name(name: str) -> str:
    name = str(name).strip()
    if not name or name in {".", ".."}:
        raise ValueError("Enter a folder name.")
    if re.search(r'[<>:"/\\|?*\x00-\x1f]', name):
        raise ValueError("Folder names cannot contain \\ / : * ? \" < > |.")
    if name.endswith((".", " ")):
        raise ValueError("Folder names cannot end with a dot or space.")
    return name


def prepare_workspace(path: str | Path) -> Path:
    root = Path(path).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    if not root.is_dir():
        raise NotADirectoryError(str(root))
    for relative in WORKSPACE_DIRS:
        (root / relative).mkdir(parents=True, exist_ok=True)
    probe = root / ".oposite-write-test"
    probe.write_text("ok", encoding="utf-8")
    probe.unlink()
    return root


def save_workspace(path: str | Path) -> Path:
    root = prepare_workspace(path)
    target = config_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix="workspace-", suffix=".tmp", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"workspace": str(root)}, stream, indent=2)
            stream.write("\n")
        os.replace(temp_name, target)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)
    return root


def load_workspace() -> Path | None:
    try:
        data = json.loads(config_path().read_text(encoding="utf-8"))
        root = Path(data["workspace"]).expanduser()
        return root.resolve() if root.is_dir() else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def choose_workspace(parent: tk.Misc) -> Path | None:
    existing = load_workspace()
    if existing is not None:
        return prepare_workspace(existing)

    create_new = messagebox.askyesnocancel(
        "Set up your OPOSITE workspace",
        "OPOSITE keeps its tools, projects, downloads and history in one folder.\n\n"
        "Choose Yes to create a new named folder, No to open an existing folder, "
        "or Cancel to close OPOSITE.",
        parent=parent,
    )
    if create_new is None:
        return None
    if create_new:
        parent_dir = filedialog.askdirectory(
            parent=parent, title="Choose where your OPOSITE folder should be created",
            mustexist=True,
        )
        if not parent_dir:
            return None
        name = simpledialog.askstring(
            "Name your workspace", "Workspace folder name:", parent=parent,
            initialvalue="OPOSITE Workspace",
        )
        if name is None:
            return None
        try:
            safe_name = validate_folder_name(name)
            return save_workspace(Path(parent_dir) / safe_name)
        except (OSError, ValueError) as exc:
            messagebox.showerror("Couldn't create workspace", str(exc), parent=parent)
            return None

    selected = filedialog.askdirectory(
        parent=parent, title="Open your existing OPOSITE workspace", mustexist=True,
    )
    if not selected:
        return None
    try:
        return save_workspace(selected)
    except (OSError, ValueError) as exc:
        messagebox.showerror("Couldn't use workspace", str(exc), parent=parent)
        return None


def set_workspace(path: str | Path) -> Path:
    return save_workspace(path)
