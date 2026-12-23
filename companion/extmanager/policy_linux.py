"""Linux Chrome/Chromium ExtensionInstallForcelist policy computation and atomic file I/O."""

from __future__ import annotations

import json
import os
import stat
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .config import LINUX_CHROME_POLICY_PATH
from .validation import is_valid_extension_id

FORCELIST_KEY = "ExtensionInstallForcelist"


class PolicyError(Exception):
    """Raised when reading, validating, or writing the Chrome policy file fails."""


def parse_forcelist_entry(entry: str) -> Optional[Tuple[str, str]]:
    """Split a '<extensionId>;<updateUrl>' policy entry into (extension_id, update_url)."""
    if not isinstance(entry, str):
        return None
    ext_id, sep, update_url = entry.partition(";")
    if not sep or not ext_id or not update_url:
        return None
    return ext_id, update_url


def compute_forcelist_add(
    entries: Sequence[str],
    ext_id: str,
    update_url: str,
) -> Tuple[List[str], bool]:
    """Return (new_entries, changed) after adding or replacing '<ext_id>;<update_url>'.

    Replaces any existing '<ext_id>;...' entries in place (deduplicating duplicates)
    and deduplicates exact duplicate entries across the list.
    """
    if not is_valid_extension_id(ext_id):
        raise ValueError("Invalid extension ID")
    if not isinstance(update_url, str) or not update_url or ";" in update_url:
        raise ValueError("Invalid update URL for policy entry")

    target = f"{ext_id};{update_url}"
    original = list(entries)
    result: List[str] = []
    seen_exact = set()
    replaced = False

    for raw in original:
        if not isinstance(raw, str):
            continue
        entry_id = raw.partition(";")[0] if ";" in raw else None
        if entry_id == ext_id:
            if not replaced:
                result.append(target)
                seen_exact.add(target)
                replaced = True
            continue
        if raw in seen_exact:
            continue
        seen_exact.add(raw)
        result.append(raw)

    if not replaced:
        result.append(target)

    return result, result != original


def compute_forcelist_remove(
    entries: Sequence[str],
    ext_id: str,
) -> Tuple[List[str], bool]:
    """Return (new_entries, changed) removing only entries whose prefix before ';' equals ext_id."""
    if not is_valid_extension_id(ext_id):
        raise ValueError("Invalid extension ID")

    original = list(entries)
    result: List[str] = []
    for raw in original:
        if isinstance(raw, str) and ";" in raw and raw.partition(";")[0] == ext_id:
            continue
        result.append(raw)

    return result, result != original


def read_policy_file(policy_path: str = LINUX_CHROME_POLICY_PATH) -> Dict[str, Any]:
    """Read our managed policy JSON file, returning {} if it does not exist yet."""
    try:
        st = os.lstat(policy_path)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise PolicyError("Failed to inspect policy file") from exc

    if stat.S_ISLNK(st.st_mode):
        raise PolicyError("Refusing to read symlink policy file")
    if not stat.S_ISREG(st.st_mode):
        raise PolicyError("Policy path is not a regular file")

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(policy_path, flags)
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise PolicyError("Failed to read or parse policy file") from exc

    if not isinstance(data, dict):
        raise PolicyError("Policy file root must be a JSON object")
    return data


def list_entries_from_policy(policy_path: str = LINUX_CHROME_POLICY_PATH) -> List[Dict[str, str]]:
    """Return parsed ExtensionInstallForcelist entries from the Linux policy JSON file."""
    data = read_policy_file(policy_path)
    raw_list = data.get(FORCELIST_KEY, [])
    if not isinstance(raw_list, list):
        raise PolicyError(f"{FORCELIST_KEY} must be a JSON array")

    entries: List[Dict[str, str]] = []
    for item in raw_list:
        parsed = parse_forcelist_entry(item)
        if parsed is not None:
            entries.append({"extensionId": parsed[0], "updateUrl": parsed[1]})
    return entries


def _ensure_dir_0755(directory: str) -> None:
    """Create missing directories with explicit mode 0o755 (ignoring umask for created dirs)."""
    missing: List[str] = []
    cur = os.path.abspath(directory)
    while not os.path.exists(cur):
        missing.append(cur)
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent

    for path in reversed(missing):
        os.mkdir(path, 0o755)
        os.chmod(path, 0o755)

    if not os.path.isdir(directory):
        raise PolicyError("Policy directory path exists and is not a directory")


def write_policy_file(policy_path: str, data: Dict[str, Any]) -> None:
    """Atomically write policy JSON (tempfile in same dir -> fsync -> chmod 0644 -> os.replace)."""
    try:
        st = os.lstat(policy_path)
        if stat.S_ISLNK(st.st_mode):
            raise PolicyError("Refusing to overwrite symlink policy file")
    except FileNotFoundError:
        pass

    abs_path = os.path.abspath(policy_path)
    parent = os.path.dirname(abs_path)
    tmp_path: Optional[str] = None
    try:
        _ensure_dir_0755(parent)
        fd, tmp_path = tempfile.mkstemp(prefix=".ext_manager.", suffix=".tmp", dir=parent)
        with os.fdopen(fd, "w", encoding="utf-8") as tmp:
            json.dump(data, tmp, indent=2)
            tmp.write("\n")
            tmp.flush()
            os.fsync(tmp.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, abs_path)
        tmp_path = None
        # Best-effort directory fsync so the rename is durable across power loss.
        if hasattr(os, "O_DIRECTORY"):
            try:
                dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
    except PolicyError:
        raise
    except OSError as exc:
        raise PolicyError("Failed to write policy file") from exc
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def apply_linux_policy(
    action: str,
    ext_id: str,
    update_url: Optional[str] = None,
    policy_path: str = LINUX_CHROME_POLICY_PATH,
) -> bool:
    """Apply an install or uninstall operation to our managed Linux policy JSON file.

    Preserves unrelated keys present in our file only. Returns True if file changed.
    """
    data = read_policy_file(policy_path)
    existing = data.get(FORCELIST_KEY, [])
    if not isinstance(existing, list) or not all(isinstance(item, str) for item in existing):
        raise PolicyError(f"{FORCELIST_KEY} must be a list of strings")

    if action == "install":
        if update_url is None:
            raise ValueError("update_url is required for install")
        new_list, changed = compute_forcelist_add(existing, ext_id, update_url)
    elif action == "uninstall":
        new_list, changed = compute_forcelist_remove(existing, ext_id)
    else:
        raise ValueError(f"Unsupported action: {action}")

    if not changed:
        return False

    data[FORCELIST_KEY] = new_list
    write_policy_file(policy_path, data)
    return True
