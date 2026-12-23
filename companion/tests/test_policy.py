"""Unit tests for Linux JSON policy and Windows registry policy modules."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from typing import Any, Dict, List, Optional, Tuple

from extmanager.policy_linux import (
    PolicyError,
    apply_linux_policy,
    compute_forcelist_add,
    compute_forcelist_remove,
    list_entries_from_policy,
)
from extmanager.policy_windows import (
    apply_windows_policy,
    compute_registry_add,
    compute_registry_remove,
    list_entries_from_registry,
)

ID_A = "a" * 32
ID_B = "b" * 32
URL_1 = "https://github.com/acme/ext/releases/latest/download/update.xml"
URL_2 = "https://raw.githubusercontent.com/acme/ext/main/update.xml"


class _FakeRegistryKey:
    def __init__(self, store: Dict[str, Tuple[str, int]]) -> None:
        self._store = store

    def __enter__(self) -> "_FakeRegistryKey":
        return self

    def __exit__(self, *_: Any) -> None:
        return None


class _FakeWinreg:
    HKEY_LOCAL_MACHINE = object()
    KEY_READ = 1
    KEY_WRITE = 2
    KEY_WOW64_64KEY = 0x0100
    REG_SZ = 1

    def __init__(self, initial: Optional[Dict[str, Dict[str, Tuple[str, int]]]] = None) -> None:
        self.keys: Dict[str, Dict[str, Tuple[str, int]]] = initial or {}
        self.last_access_flags: List[int] = []

    def OpenKeyEx(self, root: Any, subkey: str, reserved: int, access: int) -> _FakeRegistryKey:
        self.last_access_flags.append(access)
        if subkey not in self.keys:
            raise FileNotFoundError(subkey)
        return _FakeRegistryKey(self.keys[subkey])

    def CreateKeyEx(self, root: Any, subkey: str, reserved: int, access: int) -> _FakeRegistryKey:
        self.last_access_flags.append(access)
        store = self.keys.setdefault(subkey, {})
        return _FakeRegistryKey(store)

    def EnumValue(self, key: _FakeRegistryKey, index: int) -> Tuple[str, str, int]:
        items = list(key._store.items())
        if index >= len(items):
            raise OSError(259, "No more data is available")
        name, (data, val_type) = items[index]
        return name, data, val_type

    def SetValueEx(self, key: _FakeRegistryKey, name: str, reserved: int, val_type: int, val: str) -> None:
        key._store[name] = (val, val_type)

    def DeleteValue(self, key: _FakeRegistryKey, name: str) -> None:
        del key._store[name]


class TestLinuxForcelistPure(unittest.TestCase):
    """Pure function tests for Linux forcelist add/replace/dedupe/remove."""

    def test_add_new(self) -> None:
        entries, changed = compute_forcelist_add([f"{ID_B};{URL_2}"], ID_A, URL_1)
        self.assertTrue(changed)
        self.assertEqual(entries, [f"{ID_B};{URL_2}", f"{ID_A};{URL_1}"])

    def test_add_idempotent_when_unchanged(self) -> None:
        initial = [f"{ID_A};{URL_1}", f"{ID_B};{URL_2}"]
        entries, changed = compute_forcelist_add(initial, ID_A, URL_1)
        self.assertFalse(changed)
        self.assertEqual(entries, initial)

    def test_add_replaces_and_dedupes_existing(self) -> None:
        initial = [f"{ID_A};{URL_2}", f"{ID_B};{URL_2}", f"{ID_A};{URL_1}", f"{ID_B};{URL_2}"]
        entries, changed = compute_forcelist_add(initial, ID_A, URL_1)
        self.assertTrue(changed)
        self.assertEqual(entries, [f"{ID_A};{URL_1}", f"{ID_B};{URL_2}"])

    def test_remove_only_exact_id_prefix(self) -> None:
        initial = [f"{ID_A};{URL_1}", f"{ID_B};{URL_2}", f"{ID_A}", f"{ID_A}x;{URL_1}"]
        entries, changed = compute_forcelist_remove(initial, ID_A)
        self.assertTrue(changed)
        self.assertEqual(entries, [f"{ID_B};{URL_2}", f"{ID_A}", f"{ID_A}x;{URL_1}"])

    def test_remove_missing_returns_unchanged(self) -> None:
        initial = [f"{ID_B};{URL_2}"]
        entries, changed = compute_forcelist_remove(initial, ID_A)
        self.assertFalse(changed)
        self.assertEqual(entries, initial)


class TestLinuxAtomicFileIO(unittest.TestCase):
    """Atomic file write tests targeting a temporary directory."""

    def test_creates_dir_writes_0644_preserves_other_keys_no_leftover_tmp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            policy_dir = os.path.join(tmp, "policies", "managed")
            policy_path = os.path.join(policy_dir, "ext_manager.json")

            changed = apply_linux_policy("install", ID_A, URL_1, policy_path=policy_path)
            self.assertTrue(changed)
            self.assertTrue(os.path.isdir(policy_dir))
            mode = stat.S_IMODE(os.stat(policy_path).st_mode)
            self.assertEqual(mode, 0o644)
            self.assertEqual(os.listdir(policy_dir), ["ext_manager.json"])

            # Inject an unrelated key in our file and ensure it is preserved.
            with open(policy_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            data["CustomKeepKey"] = {"hello": "world"}
            with open(policy_path, "w", encoding="utf-8") as fh:
                json.dump(data, fh)

            self.assertFalse(apply_linux_policy("install", ID_A, URL_1, policy_path=policy_path))
            self.assertTrue(apply_linux_policy("install", ID_B, URL_2, policy_path=policy_path))
            entries = list_entries_from_policy(policy_path)
            self.assertEqual(
                entries,
                [
                    {"extensionId": ID_A, "updateUrl": URL_1},
                    {"extensionId": ID_B, "updateUrl": URL_2},
                ],
            )
            self.assertTrue(apply_linux_policy("uninstall", ID_A, policy_path=policy_path))
            with open(policy_path, "r", encoding="utf-8") as fh:
                final_data = json.load(fh)
            self.assertEqual(final_data["CustomKeepKey"], {"hello": "world"})
            self.assertEqual(final_data["ExtensionInstallForcelist"], [f"{ID_B};{URL_2}"])
            self.assertEqual(os.listdir(policy_dir), ["ext_manager.json"])

    def test_refuses_symlink_policy_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_file = os.path.join(tmp, "real.json")
            link_path = os.path.join(tmp, "ext_manager.json")
            with open(real_file, "w", encoding="utf-8") as fh:
                fh.write("{}")
            os.symlink(real_file, link_path)
            with self.assertRaises(PolicyError):
                apply_linux_policy("install", ID_A, URL_1, policy_path=link_path)


class TestWindowsRegistryPolicy(unittest.TestCase):
    """Pure and mocked-winreg tests for Windows policy management."""

    def test_pure_add_uses_lowest_free_slot_and_dedupes(self) -> None:
        initial = {"1": f"{ID_B};{URL_2}", "3": f"{ID_A};{URL_2}", "5": f"{ID_A};{URL_2}"}
        updated, changed = compute_registry_add(initial, ID_A, URL_1)
        self.assertTrue(changed)
        self.assertEqual(updated, {"1": f"{ID_B};{URL_2}", "2": f"{ID_A};{URL_1}"})

    def test_pure_add_idempotent(self) -> None:
        initial = {"1": f"{ID_A};{URL_1}", "2": f"{ID_B};{URL_2}"}
        updated, changed = compute_registry_add(initial, ID_A, URL_1)
        self.assertFalse(changed)
        self.assertEqual(updated, initial)

    def test_pure_remove_only_matching_id(self) -> None:
        initial = {"1": f"{ID_A};{URL_1}", "2": f"{ID_B};{URL_2}", "3": f"{ID_A}x;{URL_1}"}
        updated, changed = compute_registry_remove(initial, ID_A)
        self.assertTrue(changed)
        self.assertEqual(updated, {"2": f"{ID_B};{URL_2}", "3": f"{ID_A}x;{URL_1}"})

    def test_mocked_winreg_uses_wow64_64key_and_preserves_other_entries(self) -> None:
        fake_reg = _FakeWinreg()
        self.assertEqual(list_entries_from_registry(reg_module=fake_reg), [])
        self.assertTrue(apply_windows_policy("install", ID_A, URL_1, reg_module=fake_reg))
        self.assertTrue(apply_windows_policy("install", ID_B, URL_2, reg_module=fake_reg))
        self.assertFalse(apply_windows_policy("install", ID_A, URL_1, reg_module=fake_reg))
        self.assertEqual(
            list_entries_from_registry(reg_module=fake_reg),
            [
                {"extensionId": ID_A, "updateUrl": URL_1},
                {"extensionId": ID_B, "updateUrl": URL_2},
            ],
        )
        self.assertTrue(apply_windows_policy("uninstall", ID_A, reg_module=fake_reg))
        self.assertEqual(
            list_entries_from_registry(reg_module=fake_reg),
            [{"extensionId": ID_B, "updateUrl": URL_2}],
        )
        for flags in fake_reg.last_access_flags:
            self.assertTrue(flags & fake_reg.KEY_WOW64_64KEY)


if __name__ == "__main__":
    unittest.main()
