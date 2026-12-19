"""Safe subprocess and source-status helpers."""

from __future__ import annotations

import math
import shutil
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

# Deliberately avoid user-controlled PATH entries. These commands are the only
# executables used by the collectors and are resolved from standard system dirs.
SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
ALLOWED_COMMANDS = {
    "dmesg", "journalctl", "systemctl", "systemd-analyze",
    "systemd-detect-virt", "lsmod", "rc-status", "initctl", "sv", "s6-svstat",
}
SAFE_ENV = {
    "PATH": SAFE_PATH,
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "SYSTEMD_COLORS": "0",
    "SYSTEMD_PAGER": "cat",
    "SYSTEMD_PAGERSECURE": "1",
}


@dataclass(slots=True)
class CommandResult:
    available: bool
    ok: bool
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None
    error: str | None = None


def run_readonly(argv: Sequence[str], timeout: float = 15.0) -> CommandResult:
    """Run an allow-listed argv command without a shell or user-controlled PATH."""
    if not argv:
        return CommandResult(False, False, error="empty command")
    name = argv[0]
    if name not in ALLOWED_COMMANDS:
        return CommandResult(False, False, error=f"command is not allow-listed: {name}")
    if not math.isfinite(timeout) or timeout <= 0:
        return CommandResult(False, False, error="timeout must be finite and positive")
    resolved = shutil.which(name, path=SAFE_PATH)
    if not resolved:
        return CommandResult(False, False, error=f"command not found in standard system paths: {name}")
    try:
        executable = Path(resolved).resolve(strict=True)
        metadata = executable.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return CommandResult(False, False, error=f"unsafe executable permissions: {executable}")
        completed = subprocess.run(
            [str(executable), *argv[1:]],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
            env=SAFE_ENV,
            shell=False,
        )
        return CommandResult(
            available=True,
            ok=completed.returncode == 0,
            stdout=completed.stdout,
            stderr=completed.stderr,
            returncode=completed.returncode,
            error=None if completed.returncode == 0 else completed.stderr.strip()[:500],
        )
    except subprocess.TimeoutExpired:
        return CommandResult(True, False, error=f"timed out after {timeout:g}s")
    except OSError as exc:
        return CommandResult(True, False, error=str(exc))
