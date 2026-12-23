"""Unit tests for Ed25519 ticket verification, replay, expiry, and Node crypto interop."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
import unittest

from extmanager.tickets import TicketError, verify_ticket

from tests.test_signer import b64url_encode, keypair_from_seed, make_signed_ticket

_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
_PUB, _ = keypair_from_seed(_SEED)
_KEYRING = {"k1": _PUB}
_NOW = 1766480000
_EXT_ID = "a" * 32


def _chrome_payload(**overrides: object) -> dict:
    p = {
        "v": 1,
        "kind": "item",
        "kid": "k1",
        "jti": "jti-1",
        "iat": _NOW - 10,
        "exp": _NOW + 300,
        "sub": "user@example.com",
        "op": "install",
        "platform": "linux-x64",
        "allow_downgrade": False,
        "item": {
            "id": _EXT_ID,
            "type": "chrome_extension",
            "name": "Team Ext",
            "version": "1.2.3",
        },
        "chrome": {
            "update_xml_url": "https://github.com/acme/ext/releases/latest/download/update.xml",
        },
    }
    p.update(overrides)
    return p


class TestTickets(unittest.TestCase):
    """Tests for verify_ticket security rules."""

    def test_valid_chrome_and_utility_tickets(self) -> None:
        env = make_signed_ticket(_SEED, _chrome_payload())
        parsed = verify_ticket(
            env,
            _KEYRING,
            expected_kind="item",
            expected_platform="linux-x64",
            allowed_owners=["acme"],
            now=_NOW,
        )
        self.assertEqual(parsed["item"]["id"], _EXT_ID)

        util_payload = {
            "v": 1,
            "kind": "item",
            "kid": "k1",
            "jti": "jti-util-1",
            "iat": _NOW - 5,
            "exp": _NOW + 600,
            "sub": "user@example.com",
            "op": "install",
            "platform": "linux-x64",
            "allow_downgrade": False,
            "item": {
                "id": "my-cli",
                "type": "utility_app",
                "name": "My CLI",
                "version": "1.0.0",
            },
            "artifact": {
                "strategy": "single_binary",
                "version": "1.0.0",
                "url": "https://github.com/acme/my-cli/releases/download/v1.0.0/my-cli",
                "sha256": "b" * 64,
                "size_bytes": 1024,
                "filename": "my-cli",
                "archive_format": None,
                "entrypoint": None,
                "launch_args": [],
                "installer_kind": None,
                "deb_package": None,
                "pm_kind": None,
                "pm_package_id": None,
                "pm_version": None,
                "create_shortcut": False,
                "cli_shim_name": "my-cli",
            },
        }
        parsed_util = verify_ticket(
            make_signed_ticket(_SEED, util_payload),
            {"k1": base64.b64encode(_PUB).decode("ascii")},
            expected_kind="item",
            expected_platform="linux-x64",
            allowed_owners=["acme"],
            now=_NOW,
        )
        self.assertEqual(parsed_util["artifact"]["cli_shim_name"], "my-cli")

        # single_binary: filename=None falls back to safe entrypoint (no path separators)
        fallback_payload = json.loads(json.dumps(util_payload))
        fallback_payload["jti"] = "jti-util-2"
        fallback_payload["artifact"]["filename"] = None
        fallback_payload["artifact"]["entrypoint"] = "my-cli"
        parsed_fb = verify_ticket(
            make_signed_ticket(_SEED, fallback_payload),
            _KEYRING,
            expected_kind="item",
            expected_platform="linux-x64",
            allowed_owners=["acme"],
            now=_NOW,
        )
        self.assertEqual(parsed_fb["artifact"]["entrypoint"], "my-cli")

        bad_fb_payload = json.loads(json.dumps(fallback_payload))
        bad_fb_payload["jti"] = "jti-util-3"
        bad_fb_payload["artifact"]["entrypoint"] = "bin/my-cli"
        with self.assertRaises(TicketError) as fb_ctx:
            verify_ticket(
                make_signed_ticket(_SEED, bad_fb_payload),
                _KEYRING,
                expected_kind="item",
                expected_platform="linux-x64",
                allowed_owners=["acme"],
                now=_NOW,
            )
        self.assertEqual(fb_ctx.exception.code, "INVALID_TICKET")

    def test_expired_replayed_wrong_platform_unknown_kid_and_tamper(self) -> None:
        # Expired
        with self.assertRaises(TicketError) as ctx:
            verify_ticket(
                make_signed_ticket(_SEED, _chrome_payload(exp=_NOW - 1, iat=_NOW - 100)),
                _KEYRING,
                expected_kind="item",
                expected_platform="linux-x64",
                now=_NOW,
            )
        self.assertEqual(ctx.exception.code, "TICKET_EXPIRED")

        # Replayed JTI
        with self.assertRaises(TicketError) as ctx:
            verify_ticket(
                make_signed_ticket(_SEED, _chrome_payload(jti="seen-jti")),
                _KEYRING,
                expected_kind="item",
                expected_platform="linux-x64",
                now=_NOW,
                used_jtis={"seen-jti": _NOW + 100},
            )
        self.assertEqual(ctx.exception.code, "TICKET_REPLAYED")

        # Wrong platform
        with self.assertRaises(TicketError) as ctx:
            verify_ticket(
                make_signed_ticket(_SEED, _chrome_payload(platform="win-x64")),
                _KEYRING,
                expected_kind="item",
                expected_platform="linux-x64",
                now=_NOW,
            )
        self.assertEqual(ctx.exception.code, "INVALID_TICKET")

        # Unknown kid
        with self.assertRaises(TicketError) as ctx:
            verify_ticket(
                make_signed_ticket(_SEED, _chrome_payload(kid="unknown")),
                _KEYRING,
                expected_kind="item",
                expected_platform="linux-x64",
                now=_NOW,
            )
        self.assertEqual(ctx.exception.code, "SIGNATURE_INVALID")

        # TTL > 900
        with self.assertRaises(TicketError) as ctx:
            verify_ticket(
                make_signed_ticket(_SEED, _chrome_payload(iat=_NOW, exp=_NOW + 901)),
                _KEYRING,
                expected_kind="item",
                expected_platform="linux-x64",
                now=_NOW,
            )
        self.assertEqual(ctx.exception.code, "INVALID_TICKET")

        # Tampered payload_b64
        env = make_signed_ticket(_SEED, _chrome_payload())
        tampered = dict(env)
        tampered["payload_b64"] = b64url_encode(json.dumps(_chrome_payload(sub="evil@x.com")).encode("utf-8"))
        with self.assertRaises(TicketError) as ctx:
            verify_ticket(tampered, _KEYRING, expected_kind="item", expected_platform="linux-x64", now=_NOW)
        self.assertEqual(ctx.exception.code, "SIGNATURE_INVALID")

    def test_defense_in_depth_rejects_signed_disallowed_url(self) -> None:
        env = make_signed_ticket(
            _SEED,
            _chrome_payload(chrome={"update_xml_url": "https://github.com/evil/ext/update.xml"}),
        )
        with self.assertRaises(TicketError) as ctx:
            verify_ticket(
                env,
                _KEYRING,
                expected_kind="item",
                expected_platform="linux-x64",
                allowed_owners=["acme"],
                now=_NOW,
            )
        self.assertEqual(ctx.exception.code, "INVALID_UPDATE_URL")

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_cross_verify_with_node_crypto_ed25519(self) -> None:
        payload = _chrome_payload(jti="node-cross-1")
        payload_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        script = (
            "const crypto = require('crypto');"
            "const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');"
            "const rawPub = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);"
            "const msg = Buffer.from('extmgr-ticket-v1\\n' + process.argv[1], 'ascii');"
            "const sig = crypto.sign(null, msg, privateKey);"
            "console.log(JSON.stringify({ pub: rawPub.toString('base64url'), sig: sig.toString('base64url') }));"
        )
        proc = subprocess.run(
            ["node", "-e", script, payload_b64],
            shell=False,
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout)
        env = {"payload_b64": payload_b64, "sig_b64": out["sig"], "kid": "k1"}
        parsed = verify_ticket(
            env,
            {"k1": out["pub"]},
            expected_kind="item",
            expected_platform="linux-x64",
            allowed_owners=["acme"],
            now=_NOW,
        )
        self.assertEqual(parsed["jti"], "node-cross-1")


if __name__ == "__main__":
    unittest.main()
