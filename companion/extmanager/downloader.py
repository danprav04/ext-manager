"""Streaming HTTPS downloader with per-hop redirect allowlisting and SHA-256 verification."""

from __future__ import annotations

import hashlib
import hmac
import os
import ssl
import tempfile
import urllib.error
import urllib.request
from typing import Any, Callable, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlsplit

from .validation import (
    GITHUB_RELEASE_CDN_HOSTS,
    MAX_ARTIFACT_SIZE_BYTES,
    is_allowed_download_url,
    is_valid_sha256,
)

CHUNK_SIZE = 64 * 1024
MAX_REDIRECT_HOPS = 5
ProgressCallback = Callable[[str, str, Optional[int]], None]


class DownloadError(Exception):
    """Raised when downloading, redirect validation, or hash verification fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _is_github_origin_host(host: str) -> bool:
    return host in ("github.com", "raw.githubusercontent.com") or host.endswith(".github.io")


def is_allowed_redirect_target(
    target_url: str,
    *,
    initial_url: str,
    allowed_owners: Optional[Sequence[str]] = None,
    r2_public_host: Optional[str] = None,
) -> bool:
    """Validate a redirect hop target.

    If allowed_owners is pinned and initial_url was an owner-verified GitHub URL,
    allow redirects to GitHub's release asset CDN hosts (objects./release-assets.).
    """
    if is_allowed_download_url(
        target_url,
        allowed_owners=allowed_owners,
        r2_public_host=r2_public_host,
        allow_cws_update_url=False,
    ):
        return True

    if allowed_owners:
        init_host = (urlsplit(initial_url).hostname or "").lower()
        target_host = (urlsplit(target_url).hostname or "").lower()
        if _is_github_origin_host(init_host) and target_host in GITHUB_RELEASE_CDN_HOSTS:
            return is_allowed_download_url(
                target_url,
                allowed_owners=None,
                r2_public_host=None,
                allow_cws_update_url=False,
            )
    return False


class ValidatingRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTPRedirectHandler that re-validates every redirect hop and caps hop count."""

    def __init__(
        self,
        *,
        initial_url: str,
        allowed_owners: Optional[Sequence[str]] = None,
        r2_public_host: Optional[str] = None,
        max_hops: int = MAX_REDIRECT_HOPS,
    ) -> None:
        self.initial_url = initial_url
        self.allowed_owners = allowed_owners
        self.r2_public_host = r2_public_host
        self.max_hops = max_hops
        self.hops = 0

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request:
        self.hops += 1
        if self.hops > self.max_hops:
            raise DownloadError("REDIRECT_BLOCKED", f"Exceeded maximum redirect hops ({self.max_hops})")
        if not newurl:
            raise DownloadError("REDIRECT_BLOCKED", "Redirect missing Location target")
        resolved = urljoin(req.full_url, newurl)
        if not is_allowed_redirect_target(
            resolved,
            initial_url=self.initial_url,
            allowed_owners=self.allowed_owners,
            r2_public_host=self.r2_public_host,
        ):
            raise DownloadError("REDIRECT_BLOCKED", "Redirect target URL is blocked by policy")
        return urllib.request.Request(resolved, headers={"User-Agent": "ExtManager/2.0"})


def build_validating_opener(
    initial_url: str,
    *,
    allowed_owners: Optional[Sequence[str]] = None,
    r2_public_host: Optional[str] = None,
    max_hops: int = MAX_REDIRECT_HOPS,
) -> urllib.request.OpenerDirector:
    """Create a urllib opener enforcing default TLS verification and redirect allowlisting."""
    ctx = ssl.create_default_context()
    https_handler = urllib.request.HTTPSHandler(context=ctx)
    redirect_handler = ValidatingRedirectHandler(
        initial_url=initial_url,
        allowed_owners=allowed_owners,
        r2_public_host=r2_public_host,
        max_hops=max_hops,
    )
    return urllib.request.build_opener(https_handler, redirect_handler)


def download_and_verify(
    url: str,
    dest_path: str,
    *,
    expected_sha256: str,
    max_size_bytes: Optional[int] = None,
    allowed_owners: Optional[Sequence[str]] = None,
    r2_public_host: Optional[str] = None,
    progress_cb: Optional[ProgressCallback] = None,
    opener: Optional[urllib.request.OpenerDirector] = None,
    timeout: int = 60,
    allow_initial_url_override: bool = False,
) -> Tuple[str, int]:
    """Stream download to staging, enforce byte cap, and verify SHA-256 via compare_digest.

    `allow_initial_url_override` is reserved strictly for localhost unit tests.
    """
    if not allow_initial_url_override and not is_allowed_download_url(
        url,
        allowed_owners=allowed_owners,
        r2_public_host=r2_public_host,
        allow_cws_update_url=False,
    ):
        raise DownloadError("REDIRECT_BLOCKED", "Download URL is not allowed by policy")

    if not is_valid_sha256(expected_sha256):
        raise DownloadError("INVALID_TICKET", "Expected SHA-256 digest is invalid")

    if max_size_bytes is not None and max_size_bytes > 0:
        size_cap = min(max_size_bytes, MAX_ARTIFACT_SIZE_BYTES)
    else:
        size_cap = MAX_ARTIFACT_SIZE_BYTES

    dest_dir = os.path.dirname(os.path.abspath(dest_path))
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    if opener is None:
        opener = build_validating_opener(
            url,
            allowed_owners=allowed_owners,
            r2_public_host=r2_public_host,
        )

    req = urllib.request.Request(url, headers={"User-Agent": "ExtManager/2.0"})
    tmp_path: Optional[str] = None
    try:
        try:
            resp = opener.open(req, timeout=timeout)
        except DownloadError:
            raise
        except urllib.error.HTTPError as exc:
            raise DownloadError("DOWNLOAD_FAILED", f"Download failed with HTTP {exc.code}") from exc
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise DownloadError("DOWNLOAD_FAILED", f"Download failed: {exc}") from exc

        with resp:
            content_len_raw = resp.headers.get("Content-Length") if hasattr(resp, "headers") and resp.headers else None
            expected_total: Optional[int] = None
            if content_len_raw:
                try:
                    parsed_len = int(content_len_raw)
                except ValueError:
                    parsed_len = -1
                if parsed_len > size_cap:
                    raise DownloadError("DOWNLOAD_FAILED", "Remote Content-Length exceeds size limit")
                if parsed_len > 0:
                    expected_total = parsed_len

            fd, tmp_path = tempfile.mkstemp(prefix=".dl.", suffix=".part", dir=dest_dir)
            hasher = hashlib.sha256()
            total_bytes = 0
            last_pct = -1
            last_reported = 0

            with os.fdopen(fd, "wb") as fh:
                while True:
                    chunk = resp.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > size_cap:
                        raise DownloadError("DOWNLOAD_FAILED", "Download exceeded maximum allowed size")
                    hasher.update(chunk)
                    fh.write(chunk)

                    if progress_cb is not None:
                        pct: Optional[int] = None
                        if expected_total:
                            pct = min(99, int((total_bytes * 100) / expected_total))
                        if (pct is not None and pct >= last_pct + 5) or (
                            total_bytes - last_reported >= 512 * 1024
                        ):
                            last_pct = pct if pct is not None else last_pct
                            last_reported = total_bytes
                            progress_cb("downloading", f"Downloaded {total_bytes} bytes", pct)
                fh.flush()
                os.fsync(fh.fileno())

        if progress_cb is not None:
            progress_cb("hashing", "Verifying SHA-256 checksum", 99)

        actual_hex = hasher.hexdigest().lower()
        if not hmac.compare_digest(actual_hex, expected_sha256):
            raise DownloadError("HASH_MISMATCH", "Downloaded file SHA-256 does not match ticket")

        os.replace(tmp_path, os.path.abspath(dest_path))
        tmp_path = None
        return actual_hex, total_bytes
    finally:
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
