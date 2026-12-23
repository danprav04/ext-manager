"""Test-only RFC 8032 Ed25519 signer and ticket helper for unit tests."""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any, Dict, Tuple

from extmanager.ed25519 import _BASE, _L, _P, _point_mul

TICKET_DOMAIN_PREFIX = b"extmgr-ticket-v1\n"


def _encode_point(point: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, _P - 2, _P)
    ax = (x * zinv) % _P
    ay = (y * zinv) % _P
    encoded = ay | ((ax & 1) << 255)
    return encoded.to_bytes(32, "little")


def _clamp_scalar(h: bytes) -> int:
    buf = bytearray(h[:32])
    buf[0] &= 248
    buf[31] &= 127
    buf[31] |= 64
    return int.from_bytes(buf, "little")


def keypair_from_seed(seed_32: bytes) -> Tuple[bytes, bytes]:
    """Return (public_key_32, seed_32) per RFC 8032 §5.1.5."""
    assert len(seed_32) == 32
    h = hashlib.sha512(seed_32).digest()
    a = _clamp_scalar(h)
    pub = _encode_point(_point_mul(a, _BASE))
    return pub, seed_32


def sign(seed_32: bytes, message: bytes) -> bytes:
    """Sign message with RFC 8032 Ed25519 (test-only helper)."""
    pub, _ = keypair_from_seed(seed_32)
    h = hashlib.sha512(seed_32).digest()
    a = _clamp_scalar(h)
    prefix = h[32:]
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_bytes = _encode_point(_point_mul(r, _BASE))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_bytes + s.to_bytes(32, "little")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_signed_ticket(seed_32: bytes, payload: Dict[str, Any]) -> Dict[str, str]:
    payload_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    payload_b64 = b64url_encode(payload_bytes)
    sig = sign(seed_32, TICKET_DOMAIN_PREFIX + payload_b64.encode("ascii"))
    return {
        "payload_b64": payload_b64,
        "sig_b64": b64url_encode(sig),
        "kid": payload["kid"],
    }
