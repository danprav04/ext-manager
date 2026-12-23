"""Cross-process file lock and atomic local state store (installed_apps.json)."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional

from .config import ConfigError, load_strict_json_file

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows
    _fcntl = None  # type: ignore[assignment]

try:
    import msvcrt as _msvcrt  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - POSIX
    _msvcrt = None  # type: ignore[assignment]


class LockBusyError(Exception):
    """Raised when a cross-process lock cannot be acquired."""


def get_managed_root() -> str:
    """Return the per-user managed tool root directory."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(
            os.path.expanduser("~"), "AppData", "Local"
        )
        return os.path.join(base, "ToolManager")
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg and os.path.isabs(xdg):
        base = xdg
    else:
        base = os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "tool-manager")


def get_cli_bin_dir(managed_root: Optional[str] = None) -> str:
    """Return the per-user CLI shim directory."""
    if sys.platform == "win32":
        root = managed_root if managed_root is not None else get_managed_root()
        return os.path.join(root, "bin")
    return os.path.join(os.path.expanduser("~"), ".local", "bin")


def get_shortcuts_dir() -> str:
    """Return the per-user shortcut directory (.lnk on Windows, .desktop on Linux)."""
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA") or os.path.join(
            os.path.expanduser("~"), "AppData", "Roaming"
        )
        return os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "ToolManager")
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg and os.path.isabs(xdg):
        base = xdg
    else:
        base = os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "applications")


def atomic_write_json(path: str, data: Dict[str, Any], *, mode: int = 0o600) -> None:
    """Atomically write JSON (mkstemp in same dir -> flush/fsync -> chmod -> os.replace)."""
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise ConfigError(f"Refusing to overwrite symlink: {path}")
    except FileNotFoundError:
        pass

    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp_path: Optional[str] = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".state.", suffix=".tmp", dir=parent)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False, allow_nan=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        if hasattr(os, "chmod"):
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, abs_path)
        tmp_path = None
        if hasattr(os, "O_DIRECTORY"):
            try:
                dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


class FileLock:
    """Cross-process advisory file lock using flock (POSIX) or msvcrt.locking (Windows)."""

    def __init__(
        self,
        lock_path: str,
        *,
        blocking: bool = False,
        timeout: float = 5.0,
    ) -> None:
        self.lock_path = lock_path
        self.blocking = blocking
        self.timeout = timeout
        self._fd: Optional[int] = None

    def acquire(self) -> None:
        """Acquire the exclusive lock or raise LockBusyError."""
        parent = os.path.dirname(os.path.abspath(self.lock_path))
        os.makedirs(parent, mode=0o700, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(self.lock_path, flags, 0o600)
        deadline = time.monotonic() + max(self.timeout, 0.0)
        try:
            while True:
                if self._try_lock(fd):
                    self._fd = fd
                    return
                if not self.blocking or time.monotonic() >= deadline:
                    raise LockBusyError("Another ExtManager operation is currently in progress")
                time.sleep(0.05)
        except Exception:
            os.close(fd)
            raise

    def _try_lock(self, fd: int) -> bool:
        if _fcntl is not None:
            try:
                _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
                return True
            except BlockingIOError:
                return False
            except OSError:
                return False
        if _msvcrt is not None:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)
                return True
            except OSError:
                return False
        return True  # pragma: no cover

    def release(self) -> None:
        """Release the lock (never unlinks the lockfile to preserve flock exclusion)."""
        if self._fd is None:
            return
        fd = self._fd
        self._fd = None
        try:
            if _fcntl is not None:
                _fcntl.flock(fd, _fcntl.LOCK_UN)
            elif _msvcrt is not None:
                os.lseek(fd, 0, os.SEEK_SET)
                _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> "FileLock":
        self.acquire()
        return self

    def __exit__(self, *_: Any) -> None:
        self.release()


def prune_used_jtis(used_jtis: Dict[str, int], now: Optional[int] = None) -> Dict[str, int]:
    """Drop expired JTI entries whose exp <= now."""
    current = int(time.time()) if now is None else int(now)
    return {
        jti: int(exp)
        for jti, exp in used_jtis.items()
        if isinstance(jti, str) and type(exp) is int and exp > current
    }


def load_used_jtis(path: str, now: Optional[int] = None) -> Dict[str, int]:
    """Load and prune a standalone used-JTI store (used by policy_helper.py)."""
    if not os.path.exists(path):
        return {}
    raw = load_strict_json_file(path)
    jtis = raw.get("usedJtis", {})
    if not isinstance(jtis, dict):
        return {}
    return prune_used_jtis(jtis, now=now)


def save_used_jtis(path: str, used_jtis: Dict[str, int], *, mode: int = 0o600, now: Optional[int] = None) -> None:
    """Atomically persist pruned used JTIs."""
    pruned = prune_used_jtis(used_jtis, now=now)
    atomic_write_json(path, {"v": 1, "usedJtis": pruned}, mode=mode)


class StateStore:
    """Atomic store for installed utility apps, managed Chrome extensions, and used JTIs."""

    def __init__(self, managed_root: Optional[str] = None) -> None:
        self.managed_root = managed_root if managed_root is not None else get_managed_root()
        self.state_path = os.path.join(self.managed_root, "installed_apps.json")
        self.lock_path = os.path.join(self.managed_root, "host.lock")
        self.apps: Dict[str, Dict[str, Any]] = {}
        self.managed_extensions: List[str] = []
        self.used_jtis: Dict[str, int] = {}

    def lock(self, *, blocking: bool = False, timeout: float = 5.0) -> FileLock:
        """Return a cross-process FileLock bound to this managed root."""
        return FileLock(self.lock_path, blocking=blocking, timeout=timeout)

    def load(self, *, now: Optional[int] = None) -> None:
        """Load state from disk, resetting cleanly if missing."""
        if not os.path.exists(self.state_path):
            self.apps = {}
            self.managed_extensions = []
            self.used_jtis = {}
            return
        try:
            raw = load_strict_json_file(self.state_path, max_bytes=4 * 1024 * 1024)
        except ConfigError:
            self.apps = {}
            self.managed_extensions = []
            self.used_jtis = {}
            return

        raw_apps = raw.get("apps", {})
        if isinstance(raw_apps, dict):
            self.apps = {k: v for k, v in raw_apps.items() if isinstance(k, str) and isinstance(v, dict)}
        else:
            self.apps = {}

        raw_exts = raw.get("managedExtensions", [])
        if isinstance(raw_exts, list):
            seen: List[str] = []
            for item in raw_exts:
                if isinstance(item, str) and item not in seen:
                    seen.append(item)
            self.managed_extensions = seen
        else:
            self.managed_extensions = []

        raw_jtis = raw.get("usedJtis", {})
        self.used_jtis = prune_used_jtis(raw_jtis, now=now) if isinstance(raw_jtis, dict) else {}

    def save(self, *, now: Optional[int] = None) -> None:
        """Atomically persist state (pruning expired JTIs)."""
        self.used_jtis = prune_used_jtis(self.used_jtis, now=now)
        payload = {
            "v": 2,
            "apps": self.apps,
            "managedExtensions": list(self.managed_extensions),
            "usedJtis": dict(self.used_jtis),
        }
        atomic_write_json(self.state_path, payload, mode=0o600)

    def get_app(self, item_id: str) -> Optional[Dict[str, Any]]:
        return self.apps.get(item_id)

    def set_app(self, record: Dict[str, Any]) -> None:
        self.apps[str(record["id"])] = dict(record)

    def remove_app(self, item_id: str) -> bool:
        return self.apps.pop(item_id, None) is not None

    def list_apps(self) -> List[Dict[str, Any]]:
        return [dict(self.apps[k]) for k in sorted(self.apps.keys())]

    def add_managed_extension(self, ext_id: str) -> None:
        if ext_id not in self.managed_extensions:
            self.managed_extensions.append(ext_id)

    def remove_managed_extension(self, ext_id: str) -> bool:
        if ext_id in self.managed_extensions:
            self.managed_extensions.remove(ext_id)
            return True
        return False

    def list_managed_extensions(self) -> List[str]:
        return list(self.managed_extensions)

    def has_jti(self, jti: str, *, now: Optional[int] = None) -> bool:
        self.used_jtis = prune_used_jtis(self.used_jtis, now=now)
        return jti in self.used_jtis

    def record_jti(self, jti: str, exp: int, *, now: Optional[int] = None) -> None:
        self.used_jtis = prune_used_jtis(self.used_jtis, now=now)
        self.used_jtis[jti] = int(exp)
