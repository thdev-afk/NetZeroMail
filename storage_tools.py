"""Safe disk-space monitoring and cleanup for NetZero Mail.

Only regenerable caches, stale updater staging files, obsolete rollback copies,
and oversized application logs are eligible for cleanup. Mail, contacts, account
settings, credentials, drafts, and LAN pairing files are never touched here.
"""
from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Iterable

GIB = 1024 ** 3
MIB = 1024 ** 2
STORAGE_WARNING_MIN_FREE = 2 * GIB
STORAGE_AUTO_CLEAN_MIN_FREE = int(1.25 * GIB)
STORAGE_CRITICAL_MIN_FREE = 512 * MIB


def format_bytes(value: int | float) -> str:
    amount = max(0.0, float(value))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if amount < 1024.0 or unit == "TB":
            return f"{amount:.1f} {unit}" if unit != "B" else f"{int(amount)} B"
        amount /= 1024.0
    return f"{amount:.1f} TB"


def _existing_parent(path: Path) -> Path:
    candidate = path.expanduser()
    while not candidate.exists() and candidate != candidate.parent:
        candidate = candidate.parent
    if candidate.exists() and not candidate.is_dir():
        candidate = candidate.parent
    return candidate if candidate.exists() else Path.home()


def get_storage_report(paths: Iterable[str | os.PathLike]) -> dict:
    """Return free-space information once per distinct local volume."""
    volumes = []
    seen = set()
    for item in paths:
        try:
            location = _existing_parent(Path(item).resolve())
            try:
                device = location.stat().st_dev
            except OSError:
                device = str(location.anchor)
            drive, _tail = os.path.splitdrive(str(location))
            identity = os.path.normcase(drive) if drive else f"device:{device}"
            if identity in seen:
                continue
            usage = shutil.disk_usage(location)
            seen.add(identity)

            free_ratio = (usage.free / usage.total) if usage.total else 0.0
            warning_threshold = max(
                STORAGE_WARNING_MIN_FREE,
                min(int(usage.total * 0.05), 10 * GIB),
            )
            cleanup_threshold = max(
                STORAGE_AUTO_CLEAN_MIN_FREE,
                min(int(usage.total * 0.025), 5 * GIB),
            )
            critical_threshold = max(
                STORAGE_CRITICAL_MIN_FREE,
                int(usage.total * 0.01),
            )
            volumes.append({
                "path": str(location),
                "total": int(usage.total),
                "free": int(usage.free),
                "used": int(usage.used),
                "free_percent": free_ratio * 100.0,
                "low": usage.free < warning_threshold,
                "auto_cleanup": usage.free < cleanup_threshold,
                "critical": usage.free < critical_threshold,
            })
        except (OSError, ValueError):
            continue

    return {
        "volumes": volumes,
        "low": any(v["low"] for v in volumes),
        "auto_cleanup": any(v["auto_cleanup"] for v in volumes),
        "critical": any(v["critical"] for v in volumes),
    }


def _path_size(path: Path) -> int:
    total = 0
    try:
        if path.is_symlink():
            return 0
        if path.is_file():
            return path.stat().st_size
        for root, dirs, files in os.walk(path, topdown=True, followlinks=False):
            root_path = Path(root)
            dirs[:] = [name for name in dirs if not (root_path / name).is_symlink()]
            for name in files:
                file_path = root_path / name
                try:
                    if not file_path.is_symlink():
                        total += file_path.stat().st_size
                except OSError:
                    pass
    except OSError:
        pass
    return total


def _is_old(path: Path, age_seconds: float, now: float) -> bool:
    try:
        return (now - path.stat().st_mtime) >= age_seconds
    except OSError:
        return False


def _remove_tree(path: Path, allowed_parent: Path, result: dict) -> None:
    try:
        if path.is_symlink() or not path.is_dir():
            return
        parent = allowed_parent.resolve()
        resolved = path.resolve()
        if resolved.parent != parent:
            return
        size = _path_size(path)
        shutil.rmtree(path)
        result["freed_bytes"] += size
        result["removed_items"].append(str(path))
    except (OSError, ValueError):
        pass


def _remove_file(path: Path, allowed_parent: Path, result: dict) -> None:
    try:
        if path.is_symlink() or not path.is_file():
            return
        if path.resolve().parent != allowed_parent.resolve():
            return
        size = path.stat().st_size
        path.unlink()
        result["freed_bytes"] += size
        result["removed_items"].append(str(path))
    except (OSError, ValueError):
        pass


def _trim_log(path: Path, max_bytes: int, keep_bytes: int, result: dict) -> None:
    """Keep the newest portion of known app logs instead of deleting them."""
    temp = path.with_name(path.name + ".storage-trim.tmp")
    try:
        if path.is_symlink() or not path.is_file():
            return
        old_size = path.stat().st_size
        if old_size <= max_bytes:
            return
        with path.open("rb") as source:
            source.seek(-keep_bytes, os.SEEK_END)
            tail = source.read()
        with temp.open("wb") as target:
            target.write(b"[Older log contents trimmed by NetZero Mail storage cleanup]\n")
            target.write(tail)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temp, path)
        new_size = path.stat().st_size
        result["freed_bytes"] += max(0, old_size - new_size)
        result["trimmed_logs"].append(str(path))
    except OSError:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass


def cleanup_safe_storage(
    data_dir: str | os.PathLike,
    render_cache: str | os.PathLike,
    install_dir: str | os.PathLike | None = None,
    protected_paths: Iterable[str | os.PathLike] = (),
    updater_busy: bool = False,
    now: float | None = None,
) -> dict:
    """Free space without removing mail or personal account data.

    The newest updater rollback directory and the currently pending staged
    update are preserved. The current email's render directory can be supplied
    via protected_paths so it remains available while displayed.
    """
    data_root = Path(data_dir).expanduser().resolve()
    cache_root = Path(render_cache).expanduser().resolve()
    updates_root = data_root / "updates"
    current_time = time.time() if now is None else float(now)
    protected = set()
    for item in protected_paths:
        try:
            protected.add(Path(item).expanduser().resolve())
        except (OSError, ValueError):
            pass

    result = {"freed_bytes": 0, "removed_items": [], "trimmed_logs": []}

    # Rendered HTML and extracted inline images are regenerable from the
    # original .eml.gz message. Keep only cache folders currently in use.
    if cache_root.is_dir() and not cache_root.is_symlink():
        try:
            for child in cache_root.iterdir():
                try:
                    if child.resolve() in protected:
                        continue
                except OSError:
                    continue
                if child.is_dir() and not child.is_symlink():
                    _remove_tree(child, cache_root, result)
                elif child.is_file() and not child.is_symlink():
                    _remove_file(child, cache_root, result)
        except OSError:
            pass

    if updates_root.is_dir() and not updates_root.is_symlink():
        # An update check may be writing a staging directory at this moment.
        if not updater_busy:
            staged_root = updates_root / "staged"
            pending_stage = None
            try:
                pending = json.loads((updates_root / "pending.json").read_text(encoding="utf-8"))
                pending_stage = Path(str(pending.get("stage_dir", ""))).resolve()
                if pending_stage.parent != staged_root.resolve():
                    pending_stage = None
            except (OSError, ValueError, TypeError, json.JSONDecodeError):
                pending_stage = None

            if staged_root.is_dir() and not staged_root.is_symlink():
                try:
                    for child in staged_root.iterdir():
                        try:
                            if pending_stage is not None and child.resolve() == pending_stage:
                                continue
                        except OSError:
                            continue
                        if _is_old(child, 7 * 24 * 3600, current_time):
                            _remove_tree(child, staged_root, result)
                except OSError:
                    pass

        # Abandoned partial downloads and staging folders are not usable.
        for child in list(updates_root.iterdir()):
            try:
                if child.is_symlink():
                    continue
                if child.name.startswith("staging-") and child.is_dir() and _is_old(child, 24 * 3600, current_time):
                    _remove_tree(child, updates_root, result)
                elif child.is_file() and child.name.endswith(".part") and _is_old(child, 24 * 3600, current_time):
                    _remove_file(child, updates_root, result)
                elif child.is_file() and child.name.endswith(".tmp") and _is_old(child, 24 * 3600, current_time):
                    _remove_file(child, updates_root, result)
                elif child.is_file() and child.name.startswith("apply-job-") and child.suffix == ".json" and _is_old(child, 7 * 24 * 3600, current_time):
                    _remove_file(child, updates_root, result)
            except OSError:
                pass

        # Keep the newest rollback copy. Older ones are redundant and can
        # become large because each may contain a full application executable.
        try:
            backups = [
                child for child in updates_root.glob("backup-*")
                if child.is_dir() and not child.is_symlink()
            ]
            backups.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            for old_backup in backups[1:]:
                _remove_tree(old_backup, updates_root, result)
        except OSError:
            pass

        # The updater can append update.log while an update check runs.
        # Leave that live log alone during a concurrent check.
        if not updater_busy:
            _trim_log(updates_root / "update.log", 2 * 1024 * 1024, 768 * 1024, result)
        _trim_log(updates_root / "apply.log", 2 * 1024 * 1024, 768 * 1024, result)

    # Trim the application's connection log while keeping its recent tail.
    _trim_log(data_root / "logs" / "connection.log", 2 * 1024 * 1024, 768 * 1024, result)

    # Source installs can regenerate Python bytecode caches. The frozen EXE
    # distribution does not depend on these directories.
    if install_dir is not None:
        install_root = Path(install_dir).expanduser().resolve()
        pycache = install_root / "__pycache__"
        if pycache.is_dir() and not pycache.is_symlink():
            _remove_tree(pycache, install_root, result)

    result["removed_count"] = len(result["removed_items"]) + len(result["trimmed_logs"])
    return result
