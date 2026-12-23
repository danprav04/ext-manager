"""RFC 8032 §7.1 Ed25519 verifier tests plus tampering and malformed input guards."""

from __future__ import annotations

import hashlib
import unittest

from extmanager import ed25519

# Official RFC 8032 §7.1 test vectors (TEST 1, TEST 2, TEST 3, TEST SHA(abc)).
_VECTORS = [
    (
        "TEST 1 (empty)",
        bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        b"",
        bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ),
    ),
    (
        "TEST 2 (1-byte 0x72)",
        bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
        bytes.fromhex("72"),
        bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ),
    ),
    (
        "TEST 3 (2-byte 0xaf82)",
        bytes.fromhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
        bytes.fromhex("af82"),
        bytes.fromhex(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        ),
    ),
    (
        "TEST SHA(abc)",
        bytes.fromhex("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"),
        bytes.fromhex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        ),
        bytes.fromhex(
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
            "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"
        ),
    ),
]


class TestEd25519(unittest.TestCase):
    """Tests for companion/extmanager/ed25519.py."""

    def test_rfc8032_official_vectors(self) -> None:
        # Sanity check SHA(abc) message matches hashlib.sha512(b"abc").
        self.assertEqual(_VECTORS[3][2], hashlib.sha512(b"abc").digest())
        for label, pub, msg, sig in _VECTORS:
            with self.subTest(vector=label):
                self.assertTrue(ed25519.verify(pub, msg, sig))

    def test_tampered_signature_and_message_rejected(self) -> None:
        _, pub, msg, sig = _VECTORS[2]
        bad_sig = bytearray(sig)
        bad_sig[0] ^= 0x01
        self.assertFalse(ed25519.verify(pub, msg, bytes(bad_sig)))

        bad_sig2 = bytearray(sig)
        bad_sig2[63] ^= 0x80
        self.assertFalse(ed25519.verify(pub, msg, bytes(bad_sig2)))

        self.assertFalse(ed25519.verify(pub, msg + b"\x00", sig))
        self.assertFalse(ed25519.verify(pub, b"", sig))

    def test_non_canonical_s_rejected(self) -> None:
        _, pub, msg, sig = _VECTORS[0]
        r_bytes = sig[:32]
        s_int = int.from_bytes(sig[32:], "little")
        # Adding L produces a mathematically equivalent but non-canonical S >= L.
        non_canonical = r_bytes + (s_int + ed25519._L).to_bytes(32, "little")
        self.assertFalse(ed25519.verify(pub, msg, non_canonical))

    def test_small_order_pubkey_and_malformed_inputs(self) -> None:
        _, pub, msg, sig = _VECTORS[0]
        # Neutral point (0, 1) encoded in compressed form has order 1.
        neutral = (1).to_bytes(32, "little")
        self.assertFalse(ed25519.verify(neutral, msg, sig))
        self.assertFalse(ed25519.verify(b"\x00" * 32, msg, b"\x00" * 64))
        # Non-canonical y == p
        self.assertFalse(ed25519.verify(ed25519._P.to_bytes(32, "little"), msg, sig))
        # Wrong lengths & wrong types never raise.
        self.assertFalse(ed25519.verify(pub[:31], msg, sig))
        self.assertFalse(ed25519.verify(pub, msg, sig[:63]))
        self.assertFalse(ed25519.verify("not-bytes", msg, sig))  # type: ignore[arg-type]
        self.assertFalse(ed25519.verify(pub, "not-bytes", sig))  # type: ignore[arg-type]
        self.assertFalse(ed25519.verify(pub, msg, None))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
