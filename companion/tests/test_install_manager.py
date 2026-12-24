"""Unit tests for standalone manager extension install_manager flow & URI parser."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

_COMPANION_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _COMPANION_DIR not in sys.path:
    sys.path.insert(0, _COMPANION_DIR)

from extmanager import __version__  # noqa: E402
from extmanager.config import ConfigError, ERROR_TO_EXIT_CODE, EXIT_OK_CHANGED, parse_config  # noqa: E402
from extmanager.host import (  # noqa: E402
    NativeHost,
    is_chrome_native_messaging_argv,
    main as host_main,
    parse_install_manager_uri,
)
from extmanager.policy_helper import (  # noqa: E402
    _parse_linux_argv,
    _read_windows_request_file,
    execute_helper_request,
)
from extmanager.protocol import ProtocolError  # noqa: E402

VALID_ID = "afodnennijlgmgbbjfmcbhhgcpcdjmlk"
VALID_UPDATE_URL = "https://github.com/danprav04/ext-manager/releases/latest/download/update.xml"


def _base_config(**overrides):
    cfg = {
        "allowed_github_owners": ["danprav04"],
        "signing_keys": {},
        "r2_public_host": None,
        "api_base_url": "https://tools.danprav.me",
        "browser": "chrome",
        "helper_path": "/opt/extmanager/policy-helper",
        "manager_extension_id": VALID_ID,
        "manager_update_url": VALID_UPDATE_URL,
    }
    cfg.update(overrides)
    return cfg


class TestInstallManagerFlow(unittest.TestCase):
    def test_version_bumped(self) -> None:
        self.assertEqual(__version__, "2.3.2")

    def test_parse_config_manager_fields(self) -> None:
        cfg = parse_config(_base_config())
        self.assertEqual(cfg["manager_extension_id"], VALID_ID)
        self.assertEqual(cfg["manager_update_url"], VALID_UPDATE_URL)

        empty_cfg = parse_config(_base_config(manager_extension_id=None, manager_update_url=""))
        self.assertIsNone(empty_cfg["manager_extension_id"])
        self.assertIsNone(empty_cfg["manager_update_url"])

        with self.assertRaises(ConfigError):
            parse_config(_base_config(manager_extension_id="INVALID_ID"))

        with self.assertRaises(ConfigError):
            parse_config(_base_config(manager_update_url="https://evil.example/update.xml"))

        with self.assertRaises(ConfigError):
            parse_config(
                _base_config(
                    allowed_github_owners=["trusted"],
                    manager_update_url=VALID_UPDATE_URL,
                )
            )

    def test_parse_install_manager_uri_strict(self) -> None:
        self.assertTrue(parse_install_manager_uri("extmanager://install-manager"))
        self.assertTrue(parse_install_manager_uri("extmanager://install-manager/"))
        self.assertTrue(parse_install_manager_uri("EXTMANAGER://INSTALL-MANAGER"))

        bad_uris = [
            "",
            None,
            "https://tools.danprav.me",
            "extmanager://other-action",
            "extmanager://install-manager/extra",
            "extmanager://install-manager?id=" + VALID_ID,
            "extmanager://install-manager#frag",
            "extmanager://user@install-manager",
            "extmanager://install-manager:443",
            "extmanager://install-manager\\evil",
            "extmanager://install-manager\n",
            " extmanager://install-manager",
            "extmanager://install-manager ",
        ]
        for bad in bad_uris:
            with self.subTest(uri=bad):
                self.assertFalse(parse_install_manager_uri(bad))

    def test_policy_helper_parsers(self) -> None:
        self.assertEqual(_parse_linux_argv(["install-manager"]), {"op": "install_manager"})
        with self.assertRaises(ProtocolError):
            _parse_linux_argv(["install-manager", VALID_ID])

        with tempfile.TemporaryDirectory() as tmp:
            good_req = os.path.join(tmp, "good.json")
            with open(good_req, "w", encoding="utf-8") as fh:
                json.dump({"op": "install_manager"}, fh)
            self.assertEqual(_read_windows_request_file(good_req), {"op": "install_manager"})

            bad_req = os.path.join(tmp, "bad.json")
            with open(bad_req, "w", encoding="utf-8") as fh:
                json.dump({"op": "install_manager", "extensionId": VALID_ID}, fh)
            with self.assertRaises(ProtocolError):
                _read_windows_request_file(bad_req)

    def test_execute_helper_install_manager(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = os.path.join(tmp, "policy.lock")
            calls = []

            def fake_linux_apply(action, ext_id, update_url, policy_path=None):
                calls.append((action, ext_id, update_url, policy_path))
                return True

            parsed = parse_config(_base_config())
            code, resp = execute_helper_request(
                {"op": "install_manager"},
                parsed,
                os_name="linux",
                platform_id="linux-x64",
                lock_path=lock_path,
                apply_linux_fn=fake_linux_apply,
            )
            self.assertEqual(code, EXIT_OK_CHANGED)
            self.assertTrue(resp["ok"])
            self.assertEqual(resp["action"], "install_manager")
            self.assertEqual(
                calls,
                [("install", VALID_ID, VALID_UPDATE_URL, parsed["policy_path"])],
            )

            unconfigured = parse_config(_base_config(manager_update_url=None))
            code2, resp2 = execute_helper_request(
                {"op": "install_manager"},
                unconfigured,
                os_name="linux",
                platform_id="linux-x64",
                lock_path=lock_path,
                apply_linux_fn=fake_linux_apply,
            )
            self.assertEqual(code2, ERROR_TO_EXIT_CODE["INVALID_REQUEST"])
            self.assertFalse(resp2["ok"])
            self.assertEqual(len(calls), 1)

    def test_host_handle_install_manager_consent_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "config.json")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                json.dump(_base_config(), fh)
            host = NativeHost(
                config_path=cfg_path,
                platform_name="linux",
                platform_id="linux-x64",
                managed_root=os.path.join(tmp, "managed"),
                log_path=os.path.join(tmp, "host.log"),
            )

            with mock.patch.object(
                host,
                "_elevate_policy_helper",
                return_value={"ok": True, "changed": True},
            ) as elev:
                res_deny = host.handle_install_manager(consent_fn=lambda **_kw: False)
                self.assertEqual(res_deny["error"], "CONSENT_DENIED")
                elev.assert_not_called()

                res_ok = host.handle_install_manager(consent_fn=lambda **_kw: True)
                self.assertTrue(res_ok["ok"])
                elev.assert_called_once_with("install_manager")

            # Fail closed when no GUI and no TTY allowed
            with mock.patch("extmanager.host.detect_consent_ui", return_value="none"):
                res_no_ui = host.handle_install_manager(allow_tty_consent=False)
                self.assertEqual(res_no_ui["error"], "CONSENT_UI_UNAVAILABLE")

            # CLI rejects bad URI and unexpected args
            with mock.patch("extmanager.host.NativeHost", return_value=host):
                with mock.patch("sys.stderr", new_callable=io.StringIO):
                    rc_bad_uri = host_main(["--handle-uri", "extmanager://install-manager?x=1"])
                    rc_bad_arg = host_main(["--unknown"])
            self.assertEqual(rc_bad_uri, ERROR_TO_EXIT_CODE["INVALID_REQUEST"])
            self.assertEqual(rc_bad_arg, ERROR_TO_EXIT_CODE["INVALID_REQUEST"])

    def test_chrome_native_messaging_argv(self) -> None:
        self.assertTrue(is_chrome_native_messaging_argv([], VALID_ID))
        self.assertTrue(is_chrome_native_messaging_argv([f"chrome-extension://{VALID_ID}/"], VALID_ID))
        self.assertTrue(is_chrome_native_messaging_argv([f"chrome-extension://{VALID_ID}"], VALID_ID))
        self.assertTrue(
            is_chrome_native_messaging_argv([f"chrome-extension://{VALID_ID}/", "--parent-window=0"], VALID_ID)
        )
        self.assertTrue(
            is_chrome_native_messaging_argv([f"chrome-extension://{VALID_ID}/", "--parent-window=123456"], VALID_ID)
        )
        self.assertTrue(is_chrome_native_messaging_argv([f"chrome-extension://{'a' * 32}/"], None))

        bad_argvs = [
            [f"chrome-extension://{'b' * 32}/"],  # mismatched expected_extension_id
            ["chrome-extension://INVALID/"],
            ["https://example.com/"],
            [f"chrome-extension://{VALID_ID}/", "--parent-window=-1"],
            [f"chrome-extension://{VALID_ID}/", "--parent-window=abc"],
            [f"chrome-extension://{VALID_ID}/", "--other=1"],
            [f"chrome-extension://{VALID_ID}/", "--parent-window=0", "--extra"],
            ["--parent-window=0"],
        ]
        for argv in bad_argvs:
            with self.subTest(argv=argv):
                self.assertFalse(is_chrome_native_messaging_argv(argv, VALID_ID))

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "config.json")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                json.dump(_base_config(), fh)
            host = NativeHost(
                config_path=cfg_path,
                platform_name="windows",
                platform_id="win-x64",
                managed_root=os.path.join(tmp, "managed"),
                log_path=os.path.join(tmp, "host.log"),
            )
            with mock.patch("extmanager.host.NativeHost", return_value=host):
                with mock.patch.object(host, "run_loop", return_value=0) as loop:
                    rc_win = host_main([f"chrome-extension://{VALID_ID}/", "--parent-window=0"])
                    rc_posix = host_main([f"chrome-extension://{VALID_ID}/"])
                    self.assertEqual(rc_win, 0)
                    self.assertEqual(rc_posix, 0)
                    self.assertEqual(loop.call_count, 2)
                with mock.patch("sys.stderr", new_callable=io.StringIO):
                    rc_wrong = host_main([f"chrome-extension://{'c' * 32}/", "--parent-window=0"])
                    self.assertEqual(rc_wrong, ERROR_TO_EXIT_CODE["INVALID_REQUEST"])


if __name__ == "__main__":
    unittest.main()
