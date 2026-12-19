"""Private local storage for boot snapshots."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from boottrace.model import BootRecord

DEFAULT_STORE = Path(os.environ.get("BOOTTRACE_HOME", Path.home() / ".local/share/boottrace"))
SAFE_ID = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")


def store_record(record: BootRecord, store_dir: Path = DEFAULT_STORE) -> Path:
    store_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        store_dir.chmod(0o700)
    except OSError:
        pass
    safe_id = record.boot_id if SAFE_ID.fullmatch(record.boot_id) else "unknown"
    target = store_dir / f"{safe_id}.json"
    _atomic_json(target, record.to_dict())
    _atomic_json(store_dir / "latest.json", {"boot_id": record.boot_id, "snapshot": target.name})
    return target


def load_record(identifier: str | Path | None = None, store_dir: Path = DEFAULT_STORE) -> BootRecord:
    if identifier is None or str(identifier) == "latest":
        latest_path = store_dir / "latest.json"
        try:
            latest = json.loads(latest_path.read_text(encoding="utf-8"))
            path = store_dir / latest["snapshot"]
        except (OSError, ValueError, KeyError) as exc:
            raise FileNotFoundError(f"No latest snapshot in {store_dir}: {exc}") from exc
    else:
        candidate = Path(identifier).expanduser()
        if candidate.is_file():
            path = candidate
        else:
            safe_id = str(identifier)
            if not SAFE_ID.fullmatch(safe_id):
                raise ValueError("Snapshot ID contains unsupported characters")
            path = store_dir / f"{safe_id}.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return BootRecord.from_dict(payload)
    except FileNotFoundError:
        raise FileNotFoundError(f"Snapshot not found: {path}") from None
    except (json.JSONDecodeError, TypeError, KeyError) as exc:
        raise ValueError(f"Invalid boot snapshot {path}: {exc}") from exc


def list_snapshots(store_dir: Path = DEFAULT_STORE) -> list[Path]:
    return sorted((path for path in store_dir.glob("*.json") if path.name != "latest.json"),
                  key=lambda path: path.stat().st_mtime if path.exists() else 0)


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    data = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
