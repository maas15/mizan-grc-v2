"""Identify the backend source once per process, before serving any requests."""
import os
from pathlib import Path
import re
import subprocess


def backend_release(root):
    if os.environ.get("RENDER") == "true":
        sha = os.environ.get("RENDER_GIT_COMMIT", "")
        if re.fullmatch(r"[0-9a-fA-F]{40}", sha):
            return sha.lower(), "render_git_commit"
        return None, None

    if not (Path(root) / ".git").exists():
        return None, None
    try:
        # One status snapshot binds the full commit to a clean, directly attached
        # worktree. Suppress ambient Git repository overrides and index refreshes.
        status = subprocess.run(
            ["git", "--no-optional-locks", "status", "--porcelain=v2", "--branch",
             "--untracked-files=normal", "--ignore-submodules=none"],
            cwd=root, env={k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3, check=True,
        ).stdout.splitlines()
    except (OSError, subprocess.SubprocessError):
        return None, None
    if any(not line.startswith(b"# ") for line in status):
        return None, None
    for line in status:
        match = re.fullmatch(rb"# branch\.oid ([0-9a-f]{40})", line)
        if match:
            return match[1].decode("ascii"), "clean_git_checkout"
    return None, None
