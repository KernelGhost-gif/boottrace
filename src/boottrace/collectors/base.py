"""Safe subprocess and source-status helpers."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Sequence


@dataclass(slots=True)
class CommandResult:
    available: bool
    ok: bool
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None
    error: str | None = None


def run_readonly(argv: Sequence[str], timeout: float = 15.0) -> CommandResult:
    """Run a fixed argv command without a shell; never modify system state."""
    if not argv or not shutil.which(argv[0]):
        return CommandResult(available=False, ok=False, error=f"command not found: {argv[0] if argv else ''}")
    try:
        completed = subprocess.run(
            list(argv), capture_output=True, text=True, errors="replace", timeout=timeout,
            check=False, env=None,
        )
        return CommandResult(
            available=True, ok=completed.returncode == 0, stdout=completed.stdout,
            stderr=completed.stderr, returncode=completed.returncode,
            error=None if completed.returncode == 0 else completed.stderr.strip()[:500],
        )
    except subprocess.TimeoutExpired:
        return CommandResult(available=True, ok=False, error=f"timed out after {timeout:g}s")
    except OSError as exc:
        return CommandResult(available=True, ok=False, error=str(exc))
