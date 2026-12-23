"""Pure-Python verify-only RFC 8032 Ed25519 implementation (stdlib only).

Used for verifying server-signed install and companion-update tickets against
the pinned public keyring in installer-owned config.json.
"""

from __future__ import annotations

import hashlib
from typing import Optional, Tuple

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)

# Extended Twisted Edwards coordinates: (X, Y, Z, T) with x=X/Z, y=Y/Z, xy=T/Z
_Point = Tuple[int, int, int, int]
_IDENTITY: _Point = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> Optional[int]:
    """Recover x-coordinate on edwards25519 from y and sign bit (RFC 8032 §5.1.3)."""
    if y >= _P:
        return None
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    x2 = (u * pow(v, _P - 2, _P)) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _make_base_point() -> _Point:
    y = (4 * pow(5, _P - 2, _P)) % _P
    x = _recover_x(y, 0)
    assert x is not None
    return (x, y, 1, (x * y) % _P)


_BASE: _Point = _make_base_point()


def _point_add(p1: _Point, p2: _Point) -> _Point:
    """Complete extended Twisted Edwards point addition for a = -1 (RFC 8032 §5.1.4)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(scalar: int, point: _Point) -> _Point:
    """Double-and-add scalar multiplication (public data only)."""
    result: _Point = _IDENTITY
    addend: _Point = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _points_equal(p1: _Point, p2: _Point) -> bool:
    """Compare two points in extended coordinates without modular inversion."""
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def _is_identity(point: _Point) -> bool:
    return _points_equal(point, _IDENTITY)


def _decode_point(raw: bytes) -> Optional[_Point]:
    """Decode a 32-byte compressed Ed25519 point (rejecting non-canonical encodings)."""
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def verify(public_key_32: bytes, message: bytes, signature_64: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature.

    Rejects non-canonical scalars (s >= L), non-canonical or invalid curve points,
    small-order public keys, and wrong-length or wrong-type inputs.
    Never raises on malformed byte inputs; returns False instead.
    """
    try:
        if not isinstance(public_key_32, (bytes, bytearray, memoryview)):
            return False
        if not isinstance(message, (bytes, bytearray, memoryview)):
            return False
        if not isinstance(signature_64, (bytes, bytearray, memoryview)):
            return False

        pk = bytes(public_key_32)
        msg = bytes(message)
        sig = bytes(signature_64)

        if len(pk) != 32 or len(sig) != 64:
            return False

        r_bytes = sig[:32]
        s_bytes = sig[32:]
        s = int.from_bytes(s_bytes, "little")
        if s >= _L:
            return False

        a_pt = _decode_point(pk)
        if a_pt is None:
            return False
        # Reject small-order public keys (order dividing 8).
        if _is_identity(_point_mul(8, a_pt)):
            return False

        r_pt = _decode_point(r_bytes)
        if r_pt is None:
            return False

        h = hashlib.sha512(r_bytes + pk + msg).digest()
        k = int.from_bytes(h, "little") % _L

        lhs = _point_mul(s, _BASE)
        rhs = _point_add(r_pt, _point_mul(k, a_pt))
        return _points_equal(lhs, rhs)
    except Exception:  # pylint: disable=broad-except
        return False
