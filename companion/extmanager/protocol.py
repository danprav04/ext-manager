"""Chrome Native Messaging protocol v2 framing and strict request parsing."""

from __future__ import annotations

import json
import os
import struct
import sys
from typing import Any, BinaryIO, Dict, List, Mapping, Optional, Tuple

MAX_MESSAGE_BYTES = 256 * 1024  # 256 KiB inbound limit (v2)
MAX_OUTBOUND_BYTES = 1024 * 1024  # 1 MiB Chrome host->extension limit
_LEN_STRUCT = struct.Struct("<I")

_ACTION_KEYS: Dict[str, Tuple[frozenset, frozenset]] = {
    "ping": (frozenset({"action"}), frozenset({"reqId"})),
    "list": (frozenset({"action"}), frozenset({"reqId"})),
    "state": (frozenset({"action"}), frozenset({"reqId"})),
    "execute": (frozenset({"action", "ticket"}), frozenset({"reqId"})),
    "uninstall_revoked": (frozenset({"action", "itemId", "itemType"}), frozenset({"reqId"})),
    "launch": (frozenset({"action", "itemId"}), frozenset({"reqId", "apiBaseUrl", "toolToken"})),
    "open_folder": (frozenset({"action", "itemId"}), frozenset({"reqId"})),
    "logs": (frozenset({"action"}), frozenset({"reqId", "limit"})),
    "self_update": (frozenset({"action", "ticket"}), frozenset({"reqId"})),
}
VALID_ACTIONS = tuple(_ACTION_KEYS.keys())


class ProtocolError(Exception):
    """Raised when a native message violates framing, encoding, or schema rules."""

    def __init__(self, code: str, message: str, *, fatal: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.fatal = fatal


def configure_stdio_binary() -> None:
    """Switch stdin and stdout to binary mode on Windows (no-op elsewhere)."""
    if sys.platform == "win32":
        import msvcrt  # pylint: disable=import-error

        msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    """Read exactly size bytes unless EOF occurs at byte 0."""
    chunks: List[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _reject_json_constants(val: str) -> Any:
    raise ValueError(f"Disallowed JSON constant: {val}")


def read_message(stream: BinaryIO) -> Optional[Dict[str, Any]]:
    """Read one length-prefixed JSON object from stream.

    Returns None on clean EOF before the 4-byte length prefix.
    Raises ProtocolError on framing errors, oversize frames, or invalid JSON.
    """
    header = _read_exact(stream, _LEN_STRUCT.size)
    if not header:
        return None
    if len(header) != _LEN_STRUCT.size:
        raise ProtocolError("INVALID_REQUEST", "Truncated message length header", fatal=True)

    (length,) = _LEN_STRUCT.unpack(header)
    if length == 0:
        raise ProtocolError("INVALID_REQUEST", "Empty message frame", fatal=False)
    if length > MAX_MESSAGE_BYTES:
        raise ProtocolError(
            "INVALID_REQUEST",
            f"Message exceeds maximum size of {MAX_MESSAGE_BYTES} bytes",
            fatal=True,
        )

    payload = _read_exact(stream, length)
    if len(payload) != length:
        raise ProtocolError("INVALID_REQUEST", "Truncated message payload", fatal=True)

    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ProtocolError("INVALID_REQUEST", "Message is not valid UTF-8", fatal=False) from exc

    try:
        data = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constants,
        )
    except (ValueError, json.JSONDecodeError) as exc:
        raise ProtocolError("INVALID_REQUEST", "Message is not valid JSON", fatal=False) from exc

    if not isinstance(data, dict):
        raise ProtocolError("INVALID_REQUEST", "Message must be a JSON object", fatal=False)
    return data


def write_message(stream: BinaryIO, payload: Mapping[str, Any]) -> None:
    """Serialize payload as UTF-8 JSON with a 4-byte LE length prefix and flush."""
    encoded = json.dumps(
        payload,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    if len(encoded) > MAX_OUTBOUND_BYTES:
        raise ProtocolError(
            "INTERNAL",
            f"Outbound message exceeds limit of {MAX_OUTBOUND_BYTES} bytes",
            fatal=True,
        )
    stream.write(_LEN_STRUCT.pack(len(encoded)))
    stream.write(encoded)
    stream.flush()


def parse_request(raw: Any) -> Dict[str, Any]:
    """Strictly validate a v2 NativeRequest action, keys, and field types."""
    if not isinstance(raw, dict):
        raise ProtocolError("INVALID_REQUEST", "Request must be a JSON object")

    action = raw.get("action")
    if not isinstance(action, str) or action not in _ACTION_KEYS:
        raise ProtocolError("INVALID_REQUEST", "Unknown or missing action")

    required, optional = _ACTION_KEYS[action]
    actual = set(raw.keys())
    unknown = actual - (required | optional)
    if unknown:
        raise ProtocolError("INVALID_REQUEST", "Request contains unexpected keys")
    missing = required - actual
    if missing:
        raise ProtocolError("INVALID_REQUEST", "Request is missing required keys")

    result: Dict[str, Any] = {"action": action}
    if "reqId" in raw:
        req_id = raw["reqId"]
        if not isinstance(req_id, str) or not req_id or len(req_id) > 128:
            raise ProtocolError("INVALID_REQUEST", "reqId must be a non-empty string (<=128 chars)")
        result["reqId"] = req_id

    if "ticket" in required:
        ticket = raw["ticket"]
        if not isinstance(ticket, dict):
            raise ProtocolError("INVALID_REQUEST", "ticket must be a JSON object")
        result["ticket"] = ticket

    if "itemId" in required:
        item_id = raw["itemId"]
        if not isinstance(item_id, str) or not item_id:
            raise ProtocolError("INVALID_REQUEST", "itemId must be a non-empty string")
        result["itemId"] = item_id

    if "itemType" in required:
        item_type = raw["itemType"]
        if item_type not in ("chrome_extension", "utility_app"):
            raise ProtocolError("INVALID_REQUEST", "itemType must be chrome_extension or utility_app")
        result["itemType"] = item_type

    if "apiBaseUrl" in raw:
        api_url = raw["apiBaseUrl"]
        if not isinstance(api_url, str) or not api_url:
            raise ProtocolError("INVALID_REQUEST", "apiBaseUrl must be a non-empty string")
        result["apiBaseUrl"] = api_url

    if "toolToken" in raw:
        token = raw["toolToken"]
        if not isinstance(token, str) or not token or len(token) > 512:
            raise ProtocolError("INVALID_REQUEST", "toolToken must be a non-empty string")
        result["toolToken"] = token

    if "limit" in raw:
        limit = raw["limit"]
        if type(limit) is not int or limit < 1 or limit > 200:  # pylint: disable=unidiomatic-typecheck
            raise ProtocolError("INVALID_REQUEST", "limit must be an integer between 1 and 200")
        result["limit"] = limit

    return result


def make_error_response(code: str, message: str, *, req_id: Optional[str] = None) -> Dict[str, Any]:
    """Construct a NativeResponse error object."""
    resp: Dict[str, Any] = {"ok": False, "error": code, "message": message}
    if req_id is not None:
        resp["reqId"] = req_id
    return resp


def make_progress_event(
    stage: str,
    message: str,
    *,
    percent: Optional[int] = None,
    req_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct a NativeProgressEvent object."""
    event: Dict[str, Any] = {
        "ok": True,
        "event": "progress",
        "stage": stage,
        "message": message,
    }
    if percent is not None:
        event["percent"] = max(0, min(100, int(percent)))
    if req_id is not None:
        event["reqId"] = req_id
    return event
