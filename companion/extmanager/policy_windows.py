"""Windows Chrome ExtensionInstallForcelist registry policy helpers.

Imports winreg lazily/guarded so pure logic and mocked registry tests run on Linux.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from .policy_linux import PolicyError, parse_forcelist_entry
from .validation import is_valid_extension_id

try:
    import winreg as _winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows platforms
    _winreg = None

CHROME_FORCELIST_KEY = r"Software\Policies\Google\Chrome\ExtensionInstallForcelist"


def _lowest_free_index(used_names: Mapping[str, str]) -> str:
    """Return the lowest positive integer string ('1', '2', ...) not present in used_names."""
    idx = 1
    while str(idx) in used_names:
        idx += 1
    return str(idx)


def compute_registry_add(
    values: Mapping[str, str],
    ext_id: str,
    update_url: str,
) -> Tuple[Dict[str, str], bool]:
    """Compute updated HKLM ExtensionInstallForcelist values for an install.

    Removes any duplicate/old entries whose prefix before ';' equals ext_id and writes
    '<ext_id>;<update_url>' at the lowest free positive integer value name.
    Preserves all unrelated registry values untouched.
    """
    if not is_valid_extension_id(ext_id):
        raise ValueError("Invalid extension ID")
    if not isinstance(update_url, str) or not update_url or ";" in update_url:
        raise ValueError("Invalid update URL for registry policy entry")

    target = f"{ext_id};{update_url}"
    original = dict(values)
    matching_keys = [
        name
        for name, val in original.items()
        if isinstance(val, str) and ";" in val and val.partition(";")[0] == ext_id
    ]

    if len(matching_keys) == 1 and original[matching_keys[0]] == target:
        return original, False

    new_values = {k: v for k, v in original.items() if k not in matching_keys}
    slot = _lowest_free_index(new_values)
    new_values[slot] = target
    return new_values, new_values != original


def compute_registry_remove(
    values: Mapping[str, str],
    ext_id: str,
) -> Tuple[Dict[str, str], bool]:
    """Compute updated HKLM ExtensionInstallForcelist values for an uninstall.

    Deletes only values whose prefix before ';' equals ext_id.
    """
    if not is_valid_extension_id(ext_id):
        raise ValueError("Invalid extension ID")

    original = dict(values)
    new_values = {
        k: v
        for k, v in original.items()
        if not (isinstance(v, str) and ";" in v and v.partition(";")[0] == ext_id)
    }
    return new_values, len(new_values) != len(original)


def registry_values_to_entries(values: Mapping[str, str]) -> List[Dict[str, str]]:
    """Convert numbered REG_SZ registry values into sorted list response entries."""

    def _sort_key(name: str) -> Tuple[int, Any]:
        if name.isdigit():
            return (0, int(name))
        return (1, name)

    entries: List[Dict[str, str]] = []
    for name in sorted(values.keys(), key=_sort_key):
        parsed = parse_forcelist_entry(values[name])
        if parsed is not None:
            entries.append({"extensionId": parsed[0], "updateUrl": parsed[1]})
    return entries


def _require_winreg(reg_module: Any = None) -> Any:
    reg = _winreg if reg_module is None else reg_module
    if reg is None:
        raise PolicyError("winreg is unavailable on this platform")
    return reg


def read_registry_values(
    key_path: str = CHROME_FORCELIST_KEY,
    *,
    reg_module: Any = None,
) -> Dict[str, str]:
    """Read REG_SZ entries from HKLM\\<key_path> using KEY_WOW64_64KEY."""
    reg = _require_winreg(reg_module)
    access = reg.KEY_READ | reg.KEY_WOW64_64KEY
    values: Dict[str, str] = {}
    try:
        key = reg.OpenKeyEx(reg.HKEY_LOCAL_MACHINE, key_path, 0, access)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise PolicyError("Failed to open Chrome policy registry key") from exc

    with key:
        index = 0
        while True:
            try:
                name, data, value_type = reg.EnumValue(key, index)
            except OSError:
                break
            index += 1
            if value_type == reg.REG_SZ and isinstance(name, str) and isinstance(data, str):
                values[name] = data
    return values


def list_entries_from_registry(
    key_path: str = CHROME_FORCELIST_KEY,
    *,
    reg_module: Any = None,
) -> List[Dict[str, str]]:
    """Return parsed ExtensionInstallForcelist entries from HKLM without elevation."""
    return registry_values_to_entries(read_registry_values(key_path, reg_module=reg_module))


def apply_windows_policy(
    action: str,
    ext_id: str,
    update_url: Optional[str] = None,
    key_path: str = CHROME_FORCELIST_KEY,
    *,
    reg_module: Any = None,
) -> bool:
    """Apply an install or uninstall operation to HKLM ExtensionInstallForcelist."""
    reg = _require_winreg(reg_module)
    current = read_registry_values(key_path, reg_module=reg)

    if action == "install":
        if update_url is None:
            raise ValueError("update_url is required for install")
        new_values, changed = compute_registry_add(current, ext_id, update_url)
    elif action == "uninstall":
        new_values, changed = compute_registry_remove(current, ext_id)
    else:
        raise ValueError(f"Unsupported action: {action}")

    if not changed:
        return False

    access = reg.KEY_READ | reg.KEY_WRITE | reg.KEY_WOW64_64KEY
    try:
        with reg.CreateKeyEx(reg.HKEY_LOCAL_MACHINE, key_path, 0, access) as key:
            for name in current:
                if name not in new_values:
                    reg.DeleteValue(key, name)
            for name, val in new_values.items():
                if current.get(name) != val:
                    reg.SetValueEx(key, name, 0, reg.REG_SZ, val)
    except OSError as exc:
        raise PolicyError("Failed to write Chrome policy registry key") from exc

    return True
