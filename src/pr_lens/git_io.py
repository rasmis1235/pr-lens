"""Safe git diff and patch file loading helpers."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/^~-]{0,127}$")
MAX_DIFF_BYTES = 15 * 1024 * 1024  # 15 MiB safety bound


def validate_git_ref(ref: str) -> str:
    """Reject leading dashes or control characters in git base refs."""
    if not SAFE_GIT_REF_RE.match(ref) or ".." in ref or "\x00" in ref:
        raise ValueError(f"Invalid git base ref: {ref}")
    return ref


def read_git_diff(repo_dir: Path, base_ref: str) -> str:
    """Run git diff cleanly with shell=False and return unified diff text."""
    safe_ref = validate_git_ref(base_ref)
    root = repo_dir.resolve()
    res = subprocess.run(
        ["git", "-C", str(root), "diff", "--no-color", safe_ref],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        shell=False,
        check=False,
    )
    if res.returncode != 0:
        err = res.stderr.strip() or f"git diff exited with status {res.returncode}"
        raise RuntimeError(err)
    return res.stdout


def read_patch_file(patch_path: Path) -> str:
    """Read a unified diff patch file safely."""
    text = str(patch_path)
    if "\x00" in text:
        raise ValueError("Patch path contains null byte")
    resolved = patch_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"Patch file not found: {resolved}")
    if resolved.stat().st_size > MAX_DIFF_BYTES:
        raise ValueError(f"Patch file exceeds 15 MiB safety limit: {resolved}")
    return resolved.read_text(encoding="utf-8", errors="replace")
