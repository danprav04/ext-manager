"""Unit tests for downloader redirect allowlisting, SHA-256 verification, and size caps."""

from __future__ import annotations

import hashlib
import io
import os
import tempfile
import unittest
import urllib.request

from extmanager.downloader import (
    DownloadError,
    ValidatingRedirectHandler,
    download_and_verify,
    is_allowed_redirect_target,
)


class _FakeResponse(io.BytesIO):
    def __init__(self, data: bytes, headers: dict | None = None) -> None:
        super().__init__(data)
        self.headers = headers or {"Content-Length": str(len(data))}

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class _FakeOpener:
    def __init__(self, data: bytes, headers: dict | None = None) -> None:
        self._data = data
        self._headers = headers

    def open(self, _req: urllib.request.Request, timeout: int = 60) -> _FakeResponse:
        return _FakeResponse(self._data, self._headers)


class TestDownloader(unittest.TestCase):
    """Tests for redirect validation and streaming download verification."""

    def test_github_redirect_to_release_cdn_allowed_and_others_blocked(self) -> None:
        initial = "https://github.com/acme/tool/releases/download/v1.0.0/tool.zip"
        self.assertTrue(
            is_allowed_redirect_target(
                "https://objects.githubusercontent.com/github-production-release-asset/123?sig=x",
                initial_url=initial,
                allowed_owners=["acme"],
            )
        )
        self.assertTrue(
            is_allowed_redirect_target(
                "https://release-assets.githubusercontent.com/asset/123",
                initial_url=initial,
                allowed_owners=["acme"],
            )
        )
        # Other GitHub owner blocked
        self.assertFalse(
            is_allowed_redirect_target(
                "https://github.com/evil/tool/releases/download/v1.0.0/tool.zip",
                initial_url=initial,
                allowed_owners=["acme"],
            )
        )
        # Arbitrary host and HTTP downgrade blocked
        self.assertFalse(
            is_allowed_redirect_target(
                "https://evil.example/tool.zip",
                initial_url=initial,
                allowed_owners=["acme"],
            )
        )
        self.assertFalse(
            is_allowed_redirect_target(
                "http://objects.githubusercontent.com/asset/123",
                initial_url=initial,
                allowed_owners=["acme"],
            )
        )
        # R2 host allowed when configured
        self.assertTrue(
            is_allowed_redirect_target(
                "https://dl.company.example/tool.zip",
                initial_url=initial,
                allowed_owners=["acme"],
                r2_public_host="dl.company.example",
            )
        )

    def test_redirect_handler_enforces_hop_limit_and_blocks_bad_hops(self) -> None:
        initial = "https://github.com/acme/tool/releases/download/v1/tool.zip"
        handler = ValidatingRedirectHandler(initial_url=initial, allowed_owners=["acme"], max_hops=2)
        req = urllib.request.Request(initial)

        r1 = handler.redirect_request(req, None, 302, "Found", {}, "https://objects.githubusercontent.com/a1")
        self.assertEqual(r1.full_url, "https://objects.githubusercontent.com/a1")

        with self.assertRaises(DownloadError) as bad_ctx:
            handler.redirect_request(r1, None, 302, "Found", {}, "https://evil.example/malware")
        self.assertEqual(bad_ctx.exception.code, "REDIRECT_BLOCKED")

        # Next hop exceeds max_hops=2
        with self.assertRaises(DownloadError) as hop_ctx:
            handler.redirect_request(r1, None, 302, "Found", {}, "https://objects.githubusercontent.com/a2")
        self.assertEqual(hop_ctx.exception.code, "REDIRECT_BLOCKED")

    def test_download_verify_progress_hash_mismatch_and_size_cap(self) -> None:
        payload = b"hello world" * 100
        good_sha = hashlib.sha256(payload).hexdigest()
        bad_sha = "0" * 64
        url = "https://github.com/acme/tool/releases/download/v1.0.0/tool.bin"

        with tempfile.TemporaryDirectory() as tmp:
            dest = os.path.join(tmp, "tool.bin")
            events = []
            digest, size = download_and_verify(
                url,
                dest,
                expected_sha256=good_sha,
                allowed_owners=["acme"],
                opener=_FakeOpener(payload),  # type: ignore[arg-type]
                progress_cb=lambda stage, msg, pct: events.append((stage, pct)),
            )
            self.assertEqual(digest, good_sha)
            self.assertEqual(size, len(payload))
            self.assertTrue(os.path.isfile(dest))
            self.assertTrue(any(stage == "hashing" for stage, _ in events))

            # Hash mismatch removes staged file and raises HASH_MISMATCH
            dest_bad = os.path.join(tmp, "bad.bin")
            with self.assertRaises(DownloadError) as ctx:
                download_and_verify(
                    url,
                    dest_bad,
                    expected_sha256=bad_sha,
                    allowed_owners=["acme"],
                    opener=_FakeOpener(payload),  # type: ignore[arg-type]
                )
            self.assertEqual(ctx.exception.code, "HASH_MISMATCH")
            self.assertFalse(os.path.exists(dest_bad))
            self.assertEqual([f for f in os.listdir(tmp) if f.startswith(".dl.")], [])

            # Size cap exceeded (streaming without Content-Length)
            dest_big = os.path.join(tmp, "big.bin")
            with self.assertRaises(DownloadError) as big_ctx:
                download_and_verify(
                    url,
                    dest_big,
                    expected_sha256=good_sha,
                    max_size_bytes=50,
                    allowed_owners=["acme"],
                    opener=_FakeOpener(payload, headers={}),  # type: ignore[arg-type]
                )
            self.assertEqual(big_ctx.exception.code, "DOWNLOAD_FAILED")
            self.assertFalse(os.path.exists(dest_big))


if __name__ == "__main__":
    unittest.main()
