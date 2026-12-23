"""Protocol v2 framing and strict request parsing unit tests."""

from __future__ import annotations

import io
import json
import struct
import unittest

from extmanager.protocol import (
    MAX_MESSAGE_BYTES,
    MAX_OUTBOUND_BYTES,
    ProtocolError,
    make_progress_event,
    parse_request,
    read_message,
    write_message,
)


def _frame(raw: bytes) -> bytes:
    return struct.pack("<I", len(raw)) + raw


class TestProtocolFraming(unittest.TestCase):
    """Tests for read_message and write_message."""

    def test_round_trip_multiple_messages_and_unicode(self) -> None:
        buf = io.BytesIO()
        msgs = [
            {"action": "ping", "reqId": "r1"},
            {"action": "state", "reqId": "r2"},
            make_progress_event("downloading", "café 日本語", percent=42, req_id="r3"),
        ]
        for msg in msgs:
            write_message(buf, msg)
        buf.seek(0)
        decoded = [read_message(buf) for _ in msgs]
        self.assertEqual(decoded, msgs)
        self.assertIsNone(read_message(buf))

    def test_inbound_256kib_cap_and_outbound_1mib_cap(self) -> None:
        self.assertEqual(MAX_MESSAGE_BYTES, 256 * 1024)
        self.assertEqual(MAX_OUTBOUND_BYTES, 1024 * 1024)
        buf = io.BytesIO(struct.pack("<I", MAX_MESSAGE_BYTES + 1))
        with self.assertRaises(ProtocolError) as ctx:
            read_message(buf)
        self.assertEqual(ctx.exception.code, "INVALID_REQUEST")
        self.assertTrue(ctx.exception.fatal)

        with self.assertRaises(ProtocolError) as out_ctx:
            write_message(io.BytesIO(), {"blob": "x" * (MAX_OUTBOUND_BYTES + 10)})
        self.assertEqual(out_ctx.exception.code, "INTERNAL")

    def test_empty_truncated_and_invalid_json(self) -> None:
        with self.assertRaises(ProtocolError) as ctx0:
            read_message(io.BytesIO(struct.pack("<I", 0)))
        self.assertFalse(ctx0.exception.fatal)

        with self.assertRaises(ProtocolError) as ctx1:
            read_message(io.BytesIO(b"\x01\x02"))
        self.assertTrue(ctx1.exception.fatal)

        with self.assertRaises(ProtocolError) as ctx2:
            read_message(io.BytesIO(struct.pack("<I", 10) + b"{}"))
        self.assertTrue(ctx2.exception.fatal)

        for payload in (b"\xff\xfe", b"{bad", b'{"a":1,"a":2}', b'{"x":NaN}', b'["x"]'):
            with self.subTest(payload=payload):
                with self.assertRaises(ProtocolError) as ctx:
                    read_message(io.BytesIO(_frame(payload)))
                self.assertEqual(ctx.exception.code, "INVALID_REQUEST")


class TestParseRequestV2(unittest.TestCase):
    """Tests for strict v2 NativeRequest parsing."""

    def test_all_valid_v2_actions(self) -> None:
        ticket = {"payload_b64": "abc", "sig_b64": "def", "kid": "k1"}
        valid = [
            {"action": "ping"},
            {"action": "ping", "reqId": "r1"},
            {"action": "list", "reqId": "r2"},
            {"action": "state"},
            {"action": "execute", "reqId": "r3", "ticket": ticket},
            {"action": "uninstall_revoked", "itemId": "my-app", "itemType": "utility_app"},
            {"action": "launch", "itemId": "my-app", "apiBaseUrl": "https://a.example", "toolToken": "tt_secret"},
            {"action": "open_folder", "itemId": "my-app"},
            {"action": "logs", "limit": 100},
            {"action": "self_update", "ticket": ticket},
        ]
        for req in valid:
            with self.subTest(req=req):
                self.assertEqual(parse_request(req), req)

    def test_rejects_bad_requests(self) -> None:
        bad = [
            None,
            {"action": "install"},
            {"action": "ping", "extra": 1},
            {"action": "ping", "reqId": 123},
            {"action": "execute", "ticket": "not-obj"},
            {"action": "uninstall_revoked", "itemId": "x", "itemType": "other"},
            {"action": "logs", "limit": True},
            {"action": "logs", "limit": 0},
            {"action": "logs", "limit": 201},
            {"action": "launch", "itemId": "a", "toolToken": 999},
        ]
        for req in bad:
            with self.subTest(req=req):
                with self.assertRaises(ProtocolError):
                    parse_request(req)


if __name__ == "__main__":
    unittest.main()
