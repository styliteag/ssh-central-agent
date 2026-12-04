"""
Idempotent file edits for the installer, mirroring the Ansible modules the
playbook used: template (write_text_file), blockinfile (with_block),
lineinfile (with_line) and file state=link (ensure_symlink).

Each edit reports whether it changed anything; in check mode nothing is
written. Writes are atomic (temp file + rename) and follow symlinks, so a
dotfile-managed ~/.zshrc or ~/.ssh/config stays a symlink.
"""

import difflib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional


def with_block(text: str, marker: str, block: str) -> str:
    """
    Return text with block between "{mark}" BEGIN/END marker lines.

    An existing marked region is replaced; otherwise the block is appended.
    """
    lines = text.splitlines()
    begin, end = marker.format(mark="BEGIN"), marker.format(mark="END")
    new_block = [begin, *block.splitlines(), end]
    if begin in lines and end in lines[lines.index(begin):]:
        start = lines.index(begin)
        stop = lines.index(end, start)
        lines = lines[:start] + new_block + lines[stop + 1:]
    else:
        lines = lines + new_block
    return "\n".join(lines) + "\n"


def with_line(text: str, line: str, *, at_start: bool = False, after: Optional[str] = None) -> str:
    """
    Return text containing line; unchanged if the line is already present.

    New lines go to the start (at_start), after the last line matching the
    regex after, or else to the end.
    """
    lines = text.splitlines()
    if line in lines:
        return text
    if at_start:
        index = 0
    else:
        matches = [i for i, existing in enumerate(lines) if after and re.search(after, existing)]
        index = matches[-1] + 1 if matches else len(lines)
    return "\n".join(lines[:index] + [line] + lines[index:]) + "\n"


def show_diff(path: Path, old: str, new: str) -> None:
    """Print a unified diff of a pending change to stdout."""
    sys.stdout.writelines(
        difflib.unified_diff(
            old.splitlines(keepends=True),
            new.splitlines(keepends=True),
            fromfile=f"{path} (before)",
            tofile=f"{path} (after)",
        )
    )


def backup_file(path: Path) -> Path:
    """Copy path next to itself as <name>.<pid>.<timestamp>~ (Ansible style)."""
    stamp = time.strftime("%Y-%m-%d@%H:%M:%S")
    backup = path.with_name(f"{path.name}.{os.getpid()}.{stamp}~")
    shutil.copy2(path, backup)
    return backup


def write_text_file(
    path: Path,
    content: str,
    *,
    mode: Optional[int] = None,
    new_mode: int = 0o644,
    check: bool = False,
    diff: bool = False,
    backup: bool = False,
) -> bool:
    """
    Atomically write content to path if it differs; return True if changed.

    mode forces permissions; otherwise existing permissions are kept and a new
    file gets new_mode. A mode-only difference also counts as a change.
    """
    target = path.resolve()
    exists = target.is_file()
    old = target.read_text() if exists else ""
    current_mode = target.stat().st_mode & 0o7777 if exists else None
    final_mode = mode if mode is not None else (current_mode if current_mode is not None else new_mode)
    if exists and old == content and current_mode == final_mode:
        return False
    if diff:
        show_diff(path, old, content)
    if check:
        return True
    if backup and exists:
        backup_file(target)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(content)
        os.chmod(tmp, final_mode)
        os.replace(tmp, target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return True


def ensure_symlink(src: Path, dest: Path, *, become: bool = False, check: bool = False) -> bool:
    """Point dest at src, replacing whatever is there; return True if changed."""
    if dest.is_symlink() and os.readlink(dest) == str(src):
        return False
    if dest.is_dir() and not dest.is_symlink():
        raise OSError(f"{dest} is a directory, refusing to replace it")
    if check:
        return True
    if become:
        subprocess.run(["sudo", "ln", "-sfn", str(src), str(dest)], check=True)
        return True
    tmp = dest.with_name(f".{dest.name}.sca-link-{os.getpid()}")
    tmp.unlink(missing_ok=True)
    os.symlink(src, tmp)
    os.replace(tmp, dest)
    return True
