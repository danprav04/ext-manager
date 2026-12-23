"""Unit tests for v2 NativeHost diagnostics, streaming progress, locking, redaction, and shell=False audit."""

from __future__ import annotations

import ast
import base64
import io
import json
import os
import struct
import subprocess
import tempfile
import time
import unittest
from typing import Any, List, Optional
from unittest import mock

from extmanager import __version__
from extmanager.config import EXIT_OK_CHANGED, EXIT_OK_UNCHANGED
from extmanager.host import NativeHost
from extmanager.protocol import MAX_MESSAGE_BYTES, read_message, write_message

from tests.test_signer import keypair_from_seed, make_signed_ticket

_SEED = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
_PUB, _ = keypair_from_seed(_SEED)
ID_A = "a" * 32
URL_ACME = "https://github.com/acme/ext/releases/latest/download/update.xml"


def _signed_ext_ticket(platform: str = "linux-x64", op: str = "install", jti: str = "host-jti-1") -> dict:
    now = int(time.time())
    return make_signed_ticket(
        _SEED,
        {
            "v": 1,
            "kind": "item",
            "kid": "k1",
            "jti": jti,
            "iat": now - 5,
            "exp": now + 300,
            "sub": "user@example.com",
            "op": op,
            "platform": platform,
            "allow_downgrade": False,
            "item": {"id": ID_A, "type": "chrome_extension", "name": "Acme Ext", "version": "1.2.3"},
            "chrome": {"update_xml_url": URL_ACME},
        },
    )


class TestNativeHostV2(unittest.TestCase):
    """Tests for v2 NativeHost operations and security guarantees."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.policy_path = os.path.join(self.tmpdir.name, "ext_manager.json")
        self.helper_path = os.path.join(self.tmpdir.name, "policy-helper")
        self.config_path = os.path.join(self.tmpdir.name, "config.json")
        self.managed_root = os.path.join(self.tmpdir.name, "managed")
        self.log_path = os.path.join(self.tmpdir.name, "host.log")
        with open(self.helper_path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n")
        with open(self.config_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "allowed_github_owners": ["acme"],
                    "signing_keys": {"k1": base64.b64encode(_PUB).decode("ascii")},
                    "browser": "chrome",
                },
                fh,
            )

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _make_host(
        self,
        *,
        platform_name: str = "linux",
        platform_id: str = "linux-x64",
        consent_return: bool = True,
    ) -> NativeHost:
        return NativeHost(
            config_path=self.config_path,
            platform_name=platform_name,
            platform_id=platform_id,
            policy_path=self.policy_path,
            helper_path=self.helper_path,
            managed_root=self.managed_root,
            log_path=self.log_path,
            python_path="/usr/bin/python3",
            consent_fn=lambda **_kw: consent_return,
        )

    def test_ping_diagnostics_state_and_redacted_logs(self) -> None:
        with open(self.log_path, "w", encoding="utf-8") as fh:
            fh.write("INFO hello\nINFO leaked tt_secretTokenValue123456\nINFO Bearer abcd1234efgh5678\n")

        host = self._make_host()
        ping = host.handle_request({"action": "ping", "reqId": "p1"})
        self.assertTrue(ping["ok"])
        self.assertEqual(ping["reqId"], "p1")
        self.assertEqual(ping["version"], __version__)
        for field in (
            "os",
            "arch",
            "platform",
            "policyWritable",
            "managedDir",
            "consentUi",
            "polkitAgent",
            "chromeVariant",
            "keyIds",
        ):
            self.assertIn(field, ping)
        self.assertEqual(ping["keyIds"], ["k1"])

        state_resp = host.handle_request({"action": "state", "reqId": "s1"})
        self.assertEqual(
            state_resp,
            {"ok": True, "action": "state", "reqId": "s1", "apps": [], "managedExtensions": []},
        )

        logs_resp = host.handle_request({"action": "logs", "limit": 10})
        joined = "\n".join(logs_resp["lines"])
        self.assertNotIn("tt_secretTokenValue123456", joined)
        self.assertIn("tt_[REDACTED]", joined)
        self.assertNotIn("abcd1234efgh5678", joined)

    def test_execute_streams_progress_and_checks_consent(self) -> None:
        host = self._make_host(consent_return=False)
        with mock.patch("subprocess.run") as run_mock:
            denied = host.handle_request({"action": "execute", "ticket": _signed_ext_ticket()})
            self.assertEqual(denied["error"], "CONSENT_DENIED")
            run_mock.assert_not_called()

        host_ok = self._make_host(consent_return=True)
        in_buf = io.BytesIO()
        write_message(in_buf, {"action": "execute", "reqId": "exec1", "ticket": _signed_ext_ticket(jti="exec-ok-1")})
        in_buf.seek(0)
        out_buf = io.BytesIO()

        fake_ok = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=json.dumps({"ok": True, "action": "install", "extensionId": ID_A, "changed": True}) + "\n",
            stderr="",
        )
        with (
            mock.patch("extmanager.host.verify_linux_owned_by_root_not_writable"),
            mock.patch("shutil.which", return_value="/usr/bin/pkexec"),
            mock.patch("os.geteuid", return_value=1000),
            mock.patch("subprocess.run", return_value=fake_ok) as run_mock,
        ):
            rc = host_ok.run_loop(stdin=in_buf, stdout=out_buf)
            self.assertEqual(rc, 0)
            args, kwargs = run_mock.call_args
            self.assertEqual(kwargs["shell"], False)
            self.assertEqual(args[0][0], "pkexec")
            self.assertIn("execute", args[0])
            # Ticket travels on stdin, NOT argv!
            self.assertNotIn(URL_ACME, " ".join(args[0]))

        out_buf.seek(0)
        messages = []
        while True:
            msg = read_message(out_buf)
            if msg is None:
                break
            messages.append(msg)
        self.assertTrue(any(m.get("event") == "progress" for m in messages))
        final = messages[-1]
        self.assertTrue(final["ok"])
        self.assertEqual(final["action"], "execute")
        self.assertEqual(final["reqId"], "exec1")
        self.assertTrue(final["requiresPolicyReload"])

    def test_windows_host_uses_exit_code_only_and_cleans_temp_dir(self) -> None:
        host = self._make_host(platform_name="windows", platform_id="win-x64", consent_return=True)
        seen_dirs: List[str] = []

        def fake_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess:
            self.assertEqual(kwargs["shell"], False)
            encoded = cmd[cmd.index("-EncodedCommand") + 1]
            decoded = base64.b64decode(encoded).decode("utf-16-le")
            self.assertNotIn(URL_ACME, decoded)
            for line in decoded.splitlines():
                if line.startswith("$req = "):
                    req_path = line.split("= ", 1)[1].strip().strip("'").strip('"')
                    seen_dirs.append(os.path.dirname(req_path))
                    # Deliberately do NOT write result.json — Windows helper is exit-code-only!
            return subprocess.CompletedProcess(args=cmd, returncode=EXIT_OK_UNCHANGED, stdout="", stderr="")

        with mock.patch("subprocess.run", side_effect=fake_run):
            resp = host.handle_request({"action": "execute", "ticket": _signed_ext_ticket(platform="win-x64", jti="w-1")})
        self.assertTrue(resp["ok"])
        self.assertFalse(resp["changed"])
        self.assertFalse(os.path.exists(seen_dirs[0]))

        # Exit code 0 -> changed=True
        with mock.patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(args=[], returncode=EXIT_OK_CHANGED, stdout="", stderr=""),
        ):
            resp2 = host.handle_request({"action": "execute", "ticket": _signed_ext_ticket(platform="win-x64", jti="w-2")})
        self.assertTrue(resp2["ok"])
        self.assertTrue(resp2["changed"])

    def test_uninstall_revoked_refuses_unmanaged_and_busy_lock(self) -> None:
        host = self._make_host()
        with mock.patch("subprocess.run") as run_mock:
            resp = host.handle_request(
                {"action": "uninstall_revoked", "itemId": ID_A, "itemType": "chrome_extension"}
            )
            self.assertEqual(resp["error"], "NOT_INSTALLED")
            run_mock.assert_not_called()

        # Hold the cross-process FileLock and verify BUSY is returned immediately
        with host.state.lock(blocking=False):
            busy = host.handle_request({"action": "execute", "ticket": _signed_ext_ticket(jti="busy-1")})
            self.assertEqual(busy["error"], "BUSY")

    def test_oversize_frame_exits_with_invalid_request(self) -> None:
        host = self._make_host()
        in_buf = io.BytesIO(struct.pack("<I", MAX_MESSAGE_BYTES + 1))
        out_buf = io.BytesIO()
        self.assertEqual(host.run_loop(stdin=in_buf, stdout=out_buf), 1)
        out_buf.seek(0)
        self.assertEqual(read_message(out_buf)["error"], "INVALID_REQUEST")


class TestNoUnsafeSubprocessCalls(unittest.TestCase):
    """Static AST check guaranteeing no shell=True, os.system, or os.popen calls."""

    def test_no_shell_true_or_os_system(self) -> None:
        companion_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for dirpath, _dirnames, filenames in os.walk(companion_root):
            if os.path.basename(dirpath) == "tests":
                continue
            for filename in filenames:
                if not filename.endswith(".py"):
                    continue
                path = os.path.join(dirpath, filename)
                with open(path, "r", encoding="utf-8") as fh:
                    tree = ast.parse(fh.read(), filename=path)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Call):
                        if isinstance(node.func, ast.Attribute) and node.func.attr in ("system", "popen"):
                            self.fail(f"Forbidden call .{node.func.attr} in {path}:{node.lineno}")
                        for kw in node.keywords:
                            if kw.arg == "shell":
                                if not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                                    self.fail(f"shell=True or dynamic shell= in {path}:{node.lineno}")


if __name__ == "__main__":
    unittest.main()
