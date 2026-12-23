"""Unit tests for the v2 privileged policy_helper (ticket verification & exit-code-only Windows contract)."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from unittest import mock

from extmanager.config import (
    ERROR_TO_EXIT_CODE,
    EXIT_OK_CHANGED,
    EXIT_OK_UNCHANGED,
    ConfigError,
    verify_linux_owned_by_root_not_writable,
)
from extmanager.policy_helper import (
    _read_windows_request_file,
    execute_helper_request,
    main as helper_main,
)
from extmanager.protocol import ProtocolError

from tests.test_signer import keypair_from_seed, make_signed_ticket

_SEED = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
_PUB, _ = keypair_from_seed(_SEED)
_NOW = 1766480000
ID_A = "a" * 32
URL_ACME = "https://github.com/acme/ext/releases/latest/download/update.xml"


def _chrome_ticket(
    jti: str = "h-jti-1",
    platform: str = "linux-x64",
    url: str = URL_ACME,
    now: int = _NOW,
) -> dict:
    return make_signed_ticket(
        _SEED,
        {
            "v": 1,
            "kind": "item",
            "kid": "k1",
            "jti": jti,
            "iat": now - 5,
            "exp": now + 300,
            "sub": "u@example.com",
            "op": "install",
            "platform": platform,
            "allow_downgrade": False,
            "item": {"id": ID_A, "type": "chrome_extension", "name": "Ext", "version": "1.0.0"},
            "chrome": {"update_xml_url": url},
        },
    )


class TestPolicyHelperV2(unittest.TestCase):
    """Tests for Ed25519 ticket verification, replay protection, and zero Windows temp writes."""

    def test_execute_verifies_ticket_and_tracks_replay_jtis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {
                "signing_keys": {"k1": _PUB},
                "allowed_github_owners": ["acme"],
                "r2_public_host": None,
                "policy_path": os.path.join(tmp, "ext_manager.json"),
            }
            jtis_path = os.path.join(tmp, "used_jtis.json")
            lock_path = os.path.join(tmp, "policy.lock")
            calls = []

            def fake_apply(action: str, ext_id: str, url: object, policy_path: str) -> bool:
                calls.append((action, ext_id, url))
                return True

            # Unsigned / bad ticket refused without touching policy
            code, resp = execute_helper_request(
                {"op": "execute", "ticket": {"payload_b64": "x", "sig_b64": "y", "kid": "k1"}},
                cfg,
                os_name="linux",
                platform_id="linux-x64",
                now=_NOW,
                jtis_path=jtis_path,
                lock_path=lock_path,
                apply_linux_fn=fake_apply,
            )
            self.assertEqual(code, ERROR_TO_EXIT_CODE["SIGNATURE_INVALID"])
            self.assertEqual(calls, [])

            # Valid signed ticket applies and returns EXIT_OK_CHANGED (0)
            ticket = _chrome_ticket(jti="once-1")
            code, resp = execute_helper_request(
                {"op": "execute", "ticket": ticket},
                cfg,
                os_name="linux",
                platform_id="linux-x64",
                now=_NOW,
                jtis_path=jtis_path,
                lock_path=lock_path,
                apply_linux_fn=fake_apply,
            )
            self.assertEqual(code, EXIT_OK_CHANGED)
            self.assertTrue(resp["ok"])
            self.assertEqual(calls, [("install", ID_A, URL_ACME)])

            # Replaying the exact same ticket fails with TICKET_REPLAYED
            code, resp = execute_helper_request(
                {"op": "execute", "ticket": ticket},
                cfg,
                os_name="linux",
                platform_id="linux-x64",
                now=_NOW,
                jtis_path=jtis_path,
                lock_path=lock_path,
                apply_linux_fn=fake_apply,
            )
            self.assertEqual(code, ERROR_TO_EXIT_CODE["TICKET_REPLAYED"])
            self.assertEqual(len(calls), 1)

            # Unchanged returns EXIT_OK_UNCHANGED (2)
            code, _ = execute_helper_request(
                {"op": "execute", "ticket": _chrome_ticket(jti="once-2")},
                cfg,
                os_name="linux",
                platform_id="linux-x64",
                now=_NOW,
                jtis_path=jtis_path,
                lock_path=lock_path,
                apply_linux_fn=lambda *_a, **_kw: False,
            )
            self.assertEqual(code, EXIT_OK_UNCHANGED)

    def test_windows_helper_writes_no_files_into_user_temp_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req_path = os.path.join(tmp, "request.json")
            with open(req_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {"op": "execute", "ticket": _chrome_ticket(platform="win-x64", now=int(time.time()))},
                    fh,
                )
            before_files = set(os.listdir(tmp))

            # Simulate running helper_main on Windows with mocked integrity/config/apply.
            fake_cfg = {
                "signing_keys": {"k1": _PUB},
                "allowed_github_owners": ["acme"],
                "r2_public_host": None,
                "policy_path": "unused",
            }
            with (
                mock.patch("extmanager.policy_helper.get_os_arch_platform", return_value=("windows", "x64", "win-x64")),
                mock.patch("extmanager.policy_helper.verify_helper_integrity"),
                mock.patch("extmanager.policy_helper.load_config", return_value=fake_cfg),
                mock.patch("extmanager.policy_helper.get_default_helper_jtis_path", return_value=""),
                mock.patch("extmanager.policy_helper.get_default_helper_lock_path", return_value=os.path.join(tmp, "ignored.lock")),
                mock.patch("extmanager.policy_helper.apply_windows_policy", return_value=True),
            ):
                # Use a separate lock dir so tmp dir assertion is completely pure.
                with tempfile.TemporaryDirectory() as lockdir:
                    with mock.patch(
                        "extmanager.policy_helper.get_default_helper_lock_path",
                        return_value=os.path.join(lockdir, "policy.lock"),
                    ):
                        rc = helper_main([req_path])

            self.assertEqual(rc, EXIT_OK_CHANGED)
            # CRITICAL: NO result.json or any other file was created in user temp dir!
            self.assertEqual(set(os.listdir(tmp)), before_files)

            # Symlinked request file still rejected
            link = os.path.join(tmp, "link.json")
            os.symlink(req_path, link)
            with self.assertRaises(ProtocolError):
                _read_windows_request_file(link)

    def test_linux_root_ownership_and_mode_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "config.json")
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("{}")
            fake_ok = os.stat_result((0o100644, 1, 1, 1, 0, 0, 2, 0, 0, 0))
            fake_gw = os.stat_result((0o100664, 1, 1, 1, 0, 0, 2, 0, 0, 0))
            with mock.patch("os.lstat", return_value=fake_ok):
                verify_linux_owned_by_root_not_writable(target)
            with mock.patch("os.lstat", return_value=fake_gw):
                with self.assertRaises(ConfigError):
                    verify_linux_owned_by_root_not_writable(target)


if __name__ == "__main__":
    unittest.main()
