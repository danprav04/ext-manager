"""Unit tests for utility app installer strategies, shortcuts, shims, anti-rollback, launch, and uninstall."""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
import tempfile
import unittest
import zipfile
from unittest import mock

from extmanager.installer import (
    InstallError,
    apply_companion_update_archive,
    build_package_manager_install_cmd,
    build_package_manager_uninstall_cmd,
    create_cli_shim,
    create_shortcut,
    install_utility_app,
    launch_app,
    open_app_folder,
    uninstall_utility_app,
    verify_deb_package_name,
)
from extmanager.state import StateStore


def _make_zip_bytes(entry_name: str, data: bytes) -> bytes:
    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        path = tmp.name
    try:
        with zipfile.ZipFile(path, "w") as zf:
            info = zipfile.ZipInfo(entry_name)
            info.external_attr = (stat.S_IFREG | 0o755) << 16
            zf.writestr(info, data)
        with open(path, "rb") as fh:
            return fh.read()
    finally:
        os.unlink(path)


class TestInstaller(unittest.TestCase):
    """Tests for install strategies, anti-rollback, launch, shims, and uninstall."""

    def test_portable_archive_install_update_rollback_launch_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            managed = os.path.join(tmp, "managed")
            shortcuts = os.path.join(tmp, "apps")
            bindir = os.path.join(tmp, "bin")
            state = StateStore(managed_root=managed)
            state.load()

            zip_bytes = _make_zip_bytes("bin/mytool", b"#!/bin/sh\necho ok\n")
            sha = hashlib.sha256(zip_bytes).hexdigest()

            def fake_download(_url: str, dest: str, **_kwargs: object):
                with open(dest, "wb") as fh:
                    fh.write(zip_bytes)
                return sha, len(zip_bytes)

            def _payload(ver: str, allow_downgrade: bool = False) -> dict:
                return {
                    "platform": "linux-x64",
                    "allow_downgrade": allow_downgrade,
                    "item": {"id": "my-tool", "type": "utility_app", "name": "My\nTool", "version": ver},
                    "artifact": {
                        "strategy": "portable_archive",
                        "version": ver,
                        "url": "https://github.com/acme/my-tool/releases/download/v1/t.zip",
                        "sha256": sha,
                        "size_bytes": len(zip_bytes),
                        "filename": "t.zip",
                        "archive_format": "zip",
                        "entrypoint": "bin/mytool",
                        "launch_args": ["--mode=fast"],
                        "create_shortcut": True,
                        "cli_shim_name": "mytool",
                    },
                }

            rec = install_utility_app(
                _payload("1.2.0"),
                state=state,
                platform_name="linux",
                download_fn=fake_download,
                shortcuts_dir=shortcuts,
                bin_dir=bindir,
            )
            self.assertEqual(rec["version"], "1.2.0")
            self.assertTrue(os.path.isfile(rec["shortcuts"][0]))
            with open(rec["shortcuts"][0], "r", encoding="utf-8") as fh:
                desktop = fh.read()
            self.assertIn("Name=My Tool\n", desktop)  # newline sanitized!
            self.assertTrue(os.path.islink(rec["shims"][0]))

            # Upgrade succeeds and removes old version dir
            rec2 = install_utility_app(
                _payload("1.3.0"),
                state=state,
                platform_name="linux",
                download_fn=fake_download,
                shortcuts_dir=shortcuts,
                bin_dir=bindir,
            )
            self.assertEqual(rec2["version"], "1.3.0")
            self.assertFalse(os.path.exists(rec["installPath"]))
            self.assertTrue(os.path.isdir(rec2["installPath"]))

            # Downgrade blocked without allow_downgrade
            with self.assertRaises(InstallError) as rb_ctx:
                install_utility_app(
                    _payload("1.0.0", allow_downgrade=False),
                    state=state,
                    platform_name="linux",
                    download_fn=fake_download,
                    shortcuts_dir=shortcuts,
                    bin_dir=bindir,
                )
            self.assertEqual(rb_ctx.exception.code, "DOWNGRADE_BLOCKED")

            # Launch mocked Popen + toolToken origin validation
            fake_proc = mock.MagicMock(pid=4242)
            with mock.patch("subprocess.Popen", return_value=fake_proc) as popen_mock:
                pid = launch_app(
                    "my-tool",
                    state=state,
                    platform_name="linux",
                    api_base_url="https://api.example.com/",
                    tool_token="tt_supersecret123",
                    configured_api_base_url="https://api.example.com",
                )
                self.assertEqual(pid, 4242)
                call_args, call_kwargs = popen_mock.call_args
                self.assertEqual(call_kwargs["shell"], False)
                self.assertTrue(call_kwargs["start_new_session"])
                self.assertEqual(call_kwargs["env"]["TOOLMGR_TOKEN"], "tt_supersecret123")
                self.assertEqual(call_kwargs["env"]["TOOLMGR_API"], "https://api.example.com")
                self.assertEqual(call_args[0][-1], "--mode=fast")

            # Wrong origin rejected
            with self.assertRaises(InstallError) as orig_ctx:
                launch_app(
                    "my-tool",
                    state=state,
                    platform_name="linux",
                    api_base_url="https://evil.example.com",
                    tool_token="tt_supersecret123",
                    configured_api_base_url="https://api.example.com",
                )
            self.assertEqual(orig_ctx.exception.code, "INVALID_REQUEST")

            # open_folder mocked
            with mock.patch("subprocess.Popen") as open_mock:
                open_app_folder("my-tool", state=state, platform_name="linux")
                self.assertEqual(open_mock.call_args[0][0][0], "xdg-open")
                self.assertEqual(open_mock.call_args[1]["shell"], False)

            # Downgrade allowed when allow_downgrade=True
            rec3 = install_utility_app(
                _payload("1.0.0", allow_downgrade=True),
                state=state,
                platform_name="linux",
                download_fn=fake_download,
                shortcuts_dir=shortcuts,
                bin_dir=bindir,
            )
            self.assertEqual(rec3["version"], "1.0.0")

            # Uninstall cleans up dir, shortcuts, shims, and state
            self.assertTrue(uninstall_utility_app("my-tool", state=state, shortcuts_dir=shortcuts, bin_dir=bindir))
            self.assertIsNone(state.get_app("my-tool"))
            self.assertFalse(os.path.exists(rec3["installPath"]))
            self.assertFalse(os.path.exists(rec3["shortcuts"][0]))
            self.assertFalse(os.path.lexists(rec3["shims"][0]))

    def test_single_binary_and_shim_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            managed = os.path.join(tmp, "managed")
            bindir = os.path.join(tmp, "bin")
            os.makedirs(bindir)
            # Pre-existing unrelated user file
            unrelated = os.path.join(bindir, "mybin")
            with open(unrelated, "w", encoding="utf-8") as fh:
                fh.write("user binary")

            with self.assertRaises(InstallError):
                create_cli_shim(
                    shim_name="mybin",
                    entrypoint_abs=os.path.join(managed, "apps", "x", "1.0.0", "mybin"),
                    managed_root=managed,
                    platform_name="linux",
                    bin_dir=bindir,
                )
            with open(unrelated, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "user binary")

            # Desktop entry creation escapes Name and Exec
            sc_path = create_shortcut(
                item_id="safe-app",
                name="Evil\nExec=/bin/sh",
                entrypoint_abs="/opt/app/bin",
                launch_args=["100%"],
                platform_name="linux",
                shortcuts_dir=os.path.join(tmp, "sc"),
            )
            with open(sc_path, "r", encoding="utf-8") as fh:
                txt = fh.read()
            exec_lines = [line for line in txt.splitlines() if line.startswith("Exec=")]
            self.assertEqual(len(exec_lines), 1)
            self.assertIn('"100%%"', exec_lines[0])

    def test_package_manager_cmds_have_no_silent_and_deb_verify(self) -> None:
        winget_cmd = build_package_manager_install_cmd(
            {"pm_kind": "winget", "pm_package_id": "Microsoft.PowerToys", "pm_version": "0.80.0"}
        )
        self.assertNotIn("--silent", winget_cmd)
        self.assertIn("--exact", winget_cmd)
        self.assertIn("--source", winget_cmd)
        self.assertEqual(
            build_package_manager_install_cmd({"pm_kind": "flatpak", "pm_package_id": "org.gnome.Calculator"}),
            ["flatpak", "install", "--user", "-y", "flathub", "org.gnome.Calculator"],
        )
        self.assertEqual(
            build_package_manager_uninstall_cmd("flatpak", "org.gnome.Calculator"),
            ["flatpak", "uninstall", "--user", "-y", "org.gnome.Calculator"],
        )
        self.assertEqual(
            build_package_manager_install_cmd({"pm_kind": "apt", "pm_package_id": "ripgrep", "pm_version": "14.1.0"}),
            ["pkexec", "apt-get", "install", "-y", "--", "ripgrep=14.1.0"],
        )
        self.assertEqual(
            build_package_manager_uninstall_cmd("apt", "ripgrep"),
            ["pkexec", "apt-get", "remove", "-y", "--", "ripgrep"],
        )

        mismatch = subprocess.CompletedProcess(args=[], returncode=0, stdout="evil-pkg\n", stderr="")
        with mock.patch("subprocess.run", return_value=mismatch):
            with self.assertRaises(InstallError):
                verify_deb_package_name("/tmp/fake.deb", "expected-pkg")

        # Verify .deb install and uninstall invoke apt-get with -y --
        with tempfile.TemporaryDirectory() as tmp:
            state = StateStore(managed_root=os.path.join(tmp, "managed"))
            state.load()
            fake_deb = b"fake-deb"
            sha = hashlib.sha256(fake_deb).hexdigest()

            def fake_dl(_url: str, dest: str, **_kw: object):
                with open(dest, "wb") as fh:
                    fh.write(fake_deb)
                return sha, len(fake_deb)

            seen_cmds = []

            def fake_run(cmd, **_kw):
                seen_cmds.append(cmd)
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="my-deb\n", stderr="")

            payload = {
                "platform": "linux-x64",
                "allow_downgrade": False,
                "item": {"id": "deb-app", "type": "utility_app", "name": "Deb App", "version": "1.0.0"},
                "artifact": {
                    "strategy": "installer",
                    "version": "1.0.0",
                    "url": "https://github.com/acme/deb-app/releases/download/v1.0.0/app.deb",
                    "sha256": sha,
                    "filename": "app.deb",
                    "installer_kind": "deb",
                    "deb_package": "my-deb",
                    "launch_args": [],
                    "create_shortcut": False,
                },
            }
            with mock.patch("extmanager.installer.verify_deb_package_name"):
                install_utility_app(
                    payload,
                    state=state,
                    platform_name="linux",
                    download_fn=fake_dl,
                    run_cmd=fake_run,
                )
            self.assertEqual(seen_cmds[-1][:5], ["pkexec", "apt-get", "install", "-y", "--"])
            uninstall_utility_app("deb-app", state=state, run_cmd=fake_run)
            self.assertEqual(seen_cmds[-1], ["pkexec", "apt-get", "remove", "-y", "--", "my-deb"])

    def test_single_binary_filename_fallback_to_safe_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            managed = os.path.join(tmp, "managed")
            state = StateStore(managed_root=managed)
            state.load()
            data = b"#!/bin/sh\necho ok\n"
            sha = hashlib.sha256(data).hexdigest()

            def fake_dl(_url: str, dest: str, **_kw: object):
                with open(dest, "wb") as fh:
                    fh.write(data)
                return sha, len(data)

            def _make_payload(filename, entrypoint):
                return {
                    "platform": "linux-x64",
                    "allow_downgrade": False,
                    "item": {"id": "sb-app", "type": "utility_app", "name": "SB", "version": "1.0.0"},
                    "artifact": {
                        "strategy": "single_binary",
                        "version": "1.0.0",
                        "url": "https://github.com/acme/sb/releases/download/v1.0.0/sb",
                        "sha256": sha,
                        "filename": filename,
                        "entrypoint": entrypoint,
                        "launch_args": [],
                        "create_shortcut": False,
                    },
                }

            rec = install_utility_app(
                _make_payload(None, "my-sb"),
                state=state,
                platform_name="linux",
                download_fn=fake_dl,
            )
            self.assertEqual(rec["entrypoint"], "my-sb")
            self.assertTrue(os.path.isfile(os.path.join(rec["installPath"], "my-sb")))

            with self.assertRaises(InstallError) as ctx:
                install_utility_app(
                    _make_payload(None, "sub/my-sb"),
                    state=state,
                    platform_name="linux",
                    download_fn=fake_dl,
                )
            self.assertEqual(ctx.exception.code, "INVALID_TICKET")

    def test_self_update_archive_verification_and_swap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "opt_extmanager")
            os.makedirs(target)
            staged = os.path.join(tmp, "update.zip")
            with zipfile.ZipFile(staged, "w") as zf:
                zf.writestr("extmanager/__init__.py", '__version__ = "9.9.9"\n')
                zf.writestr("ext_manager_host.py", "#!/usr/bin/env python3\n")
            with open(staged, "rb") as fh:
                good_sha = hashlib.sha256(fh.read()).hexdigest()

            with self.assertRaises(InstallError) as dg:
                apply_companion_update_archive(
                    staged, target, expected_sha256=good_sha, new_version="1.0.0", current_version="2.0.0"
                )
            self.assertEqual(dg.exception.code, "DOWNGRADE_BLOCKED")

            with self.assertRaises(InstallError) as hm:
                apply_companion_update_archive(
                    staged, target, expected_sha256="0" * 64, new_version="9.9.9", current_version="2.0.0"
                )
            self.assertEqual(hm.exception.code, "HASH_MISMATCH")

            self.assertTrue(
                apply_companion_update_archive(
                    staged, target, expected_sha256=good_sha, new_version="9.9.9", current_version="2.0.0"
                )
            )
            self.assertTrue(os.path.isfile(os.path.join(target, "extmanager", "__init__.py")))
            self.assertTrue(os.path.isfile(os.path.join(target, "ext_manager_host.py")))


if __name__ == "__main__":
    unittest.main()
