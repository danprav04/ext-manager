"""Input validation mirroring shared/src/validation.ts (v2) with companion hardening."""

from __future__ import annotations

import ipaddress
import re
from typing import Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit

EXTENSION_ID_RE = re.compile(r"^[a-p]{32}\Z")
UTILITY_APP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}\Z")
RESERVED_ITEM_IDS = ("global", "companion", "system", "admin")

SECRET_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}\Z")
SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")
CLI_SHIM_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}\Z")
LAUNCH_ARG_RE = re.compile(r"^[A-Za-z0-9_./:=@+-]{1,128}\Z")
MAX_LAUNCH_ARGS = 16
MAX_ARTIFACT_SIZE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB

WINGET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{1,127}\Z")
FLATPAK_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*){2,}\Z")
APT_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{1,127}\Z")
PM_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,63}\Z")
GITHUB_OWNER_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38})\Z", re.IGNORECASE)
GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}\Z")

ALLOWED_DOWNLOAD_HOSTS = (
    "github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)
# Backwards-compatible alias
ALLOWED_UPDATE_HOSTS = ALLOWED_DOWNLOAD_HOSTS

GITHUB_RELEASE_CDN_HOSTS = (
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)

CWS_UPDATE_HOST = "clients2.google.com"
CWS_UPDATE_PATH = "/service/update2/crx"
GITHUB_PAGES_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38})\.github\.io\Z")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z"
)
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}\Z")
_LEADING_INT_RE = re.compile(r"^\d+")
MAX_URL_LEN = 2048
MAX_UPDATE_URL_LEN = MAX_URL_LEN


def _has_forbidden_url_chars(text: str) -> bool:
    """Return True if text contains whitespace, ASCII/C1 control chars, ';', '\\', or '#'."""
    for ch in text:
        code = ord(ch)
        if ch in (";", "\\", "#") or ch.isspace() or code < 0x20 or (0x7F <= code <= 0x9F):
            return True
    return False


def _has_control_chars(text: str, *, forbid_semicolon: bool = False) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or (0x7F <= code <= 0x9F):
            return True
        if forbid_semicolon and ch == ";":
            return True
    return False


def _is_ip_literal(host: str) -> bool:
    """Return True if host parses as an IPv4 or IPv6 literal."""
    if _IPV4_RE.fullmatch(host):
        return True
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def is_valid_extension_id(ext_id: object) -> bool:
    """Return True iff ext_id matches ^[a-p]{32}$ (no trailing newline)."""
    return isinstance(ext_id, str) and EXTENSION_ID_RE.fullmatch(ext_id) is not None


def is_valid_utility_app_id(item_id: object) -> bool:
    """Return True iff item_id is a valid non-reserved utility app slug."""
    return (
        isinstance(item_id, str)
        and UTILITY_APP_ID_RE.fullmatch(item_id) is not None
        and item_id not in RESERVED_ITEM_IDS
    )


def is_valid_item_id(item_id: object, item_type: str) -> bool:
    """Validate an item id according to its CatalogItemType."""
    if item_type == "chrome_extension":
        return is_valid_extension_id(item_id)
    if item_type == "utility_app":
        return is_valid_utility_app_id(item_id)
    return False


def is_valid_any_item_id(item_id: object) -> bool:
    """Return True if item_id matches either chrome_extension or utility_app ID rules."""
    return is_valid_extension_id(item_id) or is_valid_utility_app_id(item_id)


def is_valid_sha256(val: object) -> bool:
    """Return True iff val is a 64-char lowercase hex SHA-256 digest."""
    return isinstance(val, str) and SHA256_RE.fullmatch(val) is not None


def is_valid_semver(val: object) -> bool:
    """Return True iff val is a semver string <= 64 chars."""
    return isinstance(val, str) and len(val) <= 64 and SEMVER_RE.fullmatch(val) is not None


def compare_versions(a: str, b: str) -> int:
    """Compare two numeric-prefix version strings (mirrors shared/src/validation.ts).

    Returns -1 if a < b, 0 if equal, 1 if a > b. Prerelease sorts lower than release.
    """

    def _split(v: str) -> Tuple[list, str]:
        clean = v.strip()
        if clean[:1].lower() == "v":
            clean = clean[1:]
        clean = clean.split("+", 1)[0]
        dash = clean.find("-")
        if dash == -1:
            core, pre = clean, ""
        else:
            core, pre = clean[:dash], clean[dash + 1 :]
        nums = []
        for part in core.split("."):
            m = _LEADING_INT_RE.match(part)
            nums.append(int(m.group(0)) if m else 0)
        return nums, pre

    nums_a, pre_a = _split(a)
    nums_b, pre_b = _split(b)
    max_len = max(len(nums_a), len(nums_b))
    for i in range(max_len):
        na = nums_a[i] if i < len(nums_a) else 0
        nb = nums_b[i] if i < len(nums_b) else 0
        if na < nb:
            return -1
        if na > nb:
            return 1
    if pre_a == pre_b:
        return 0
    if pre_a == "":
        return 1
    if pre_b == "":
        return -1
    return -1 if pre_a < pre_b else 1


def is_valid_r2_public_host(host: object) -> bool:
    """Validate an optional Cloudflare R2 public hostname (never IP, localhost, or .local)."""
    if not isinstance(host, str):
        return False
    lower = host.strip().lower()
    if HOSTNAME_RE.fullmatch(lower) is None:
        return False
    if _is_ip_literal(lower) or lower == "localhost" or lower.endswith(".local"):
        return False
    return True


def is_allowed_download_url(
    url: object,
    allowed_owners: Optional[Sequence[str]] = None,
    r2_public_host: Optional[str] = None,
    allow_cws_update_url: bool = False,
) -> bool:
    """Strict HTTPS allowlisted URL validator mirroring shared/src/validation.ts."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
        return False

    if _has_forbidden_url_chars(url):
        return False

    if not url.startswith("https://"):
        return False

    try:
        parsed = urlsplit(url)
    except ValueError:
        return False

    if parsed.scheme != "https" or parsed.fragment or not parsed.netloc:
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    if "[" in parsed.netloc or "]" in parsed.netloc:
        return False

    try:
        port = parsed.port
    except ValueError:
        return False

    if ":" in parsed.netloc:
        _, raw_port = parsed.netloc.split(":", 1)
        if port != 443 or raw_port != "443":
            return False
    elif port is not None and port != 443:
        return False

    raw_host = parsed.hostname
    if not raw_host:
        return False
    host = raw_host.lower()
    if _is_ip_literal(host) or ":" in host:
        return False

    expected_netloc = f"{host}:443" if ":" in parsed.netloc else host
    if parsed.netloc.lower() != expected_netloc:
        return False

    # Reject path traversal and separator/control smuggling in raw and decoded paths.
    decoded_path = unquote(parsed.path)
    if _has_control_chars(decoded_path, forbid_semicolon=True) or "\\" in decoded_path:
        return False
    if any(ch.isspace() for ch in decoded_path):
        return False
    for path_variant in (parsed.path, decoded_path):
        if any(seg in (".", "..") or "\\" in seg for seg in path_variant.split("/")):
            return False

    # Optional Chrome Web Store update endpoint.
    if allow_cws_update_url and host == CWS_UPDATE_HOST and parsed.path == CWS_UPDATE_PATH:
        return True

    # Optional configured Cloudflare R2 public host.
    r2_host = r2_public_host.strip().lower() if isinstance(r2_public_host, str) else ""
    if r2_host and is_valid_r2_public_host(r2_host) and host == r2_host:
        return True

    is_pages = GITHUB_PAGES_HOST_RE.fullmatch(host) is not None
    if host not in ALLOWED_DOWNLOAD_HOSTS and not is_pages:
        return False

    owners = (
        {o.strip().lower() for o in allowed_owners if isinstance(o, str) and o.strip()}
        if allowed_owners is not None
        else set()
    )
    if allowed_owners is not None and len(owners) > 0:
        owner: Optional[str] = None
        if is_pages:
            owner = host[: -len(".github.io")]
        elif host in ("github.com", "raw.githubusercontent.com"):
            parts = parsed.path.split("/")
            if len(parts) > 1 and parts[1]:
                owner = parts[1].lower()
        else:
            # objects./release-assets. carry no owner in path; disallow when pinned.
            return False
        if not owner or owner not in owners:
            return False

    return True


def is_allowed_update_url(
    url: object,
    allowed_owners: Optional[Sequence[str]] = None,
    r2_public_host: Optional[str] = None,
) -> bool:
    """Validate a Chrome extension update XML URL (allows CWS update endpoint)."""
    return is_allowed_download_url(
        url,
        allowed_owners=allowed_owners,
        r2_public_host=r2_public_host,
        allow_cws_update_url=True,
    )


def is_safe_https_url(url: object) -> bool:
    """Validate general HTTPS URL metadata (no control chars, whitespace, or userinfo)."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LEN:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or (0x7F <= ord(ch) <= 0x9F) for ch in url):
        return False
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
        and "@" not in parsed.netloc
    )


def is_valid_api_base_url(url: object) -> bool:
    """Validate an HTTPS API origin (scheme + host + optional port, no path/query/fragment)."""
    if not is_safe_https_url(url):
        return False
    parsed = urlsplit(str(url))
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return False
    if _is_ip_literal((parsed.hostname or "").lower()):
        return False
    return True


def is_safe_relative_path(path: object) -> bool:
    """Validate a safe relative POSIX path (no leading/trailing '/', '\\', ':', ';', '..', control)."""
    if not isinstance(path, str) or not path or len(path) > 256:
        return False
    if path.startswith("/") or path.endswith("/") or "\\" in path or ":" in path:
        return False
    if _has_control_chars(path, forbid_semicolon=True):
        return False
    return all(seg and seg not in (".", "..") for seg in path.split("/"))


def is_safe_filename(name: object) -> bool:
    """Validate a single filename without directory separators or control chars."""
    if not isinstance(name, str) or not name or len(name) > 200:
        return False
    if name in (".", ".."):
        return False
    if any(ch in ("/", "\\", ":", ";") for ch in name):
        return False
    if _has_control_chars(name):
        return False
    return True


def is_safe_cli_shim_name(name: object) -> bool:
    """Validate a CLI shim executable/symlink name."""
    return isinstance(name, str) and CLI_SHIM_NAME_RE.fullmatch(name) is not None


def is_safe_launch_arg(arg: object) -> bool:
    """Validate a single static launch argument (matches shared/src/validation.ts)."""
    return (
        isinstance(arg, str)
        and LAUNCH_ARG_RE.fullmatch(arg) is not None
        and ".." not in arg
    )


def is_valid_package_id(kind: str, pkg_id: object) -> bool:
    """Validate package manager ID according to winget, flatpak, or apt rules."""
    if not isinstance(pkg_id, str) or not pkg_id or len(pkg_id) > 255:
        return False
    if kind == "winget":
        return WINGET_ID_RE.fullmatch(pkg_id) is not None and "." in pkg_id
    if kind == "flatpak":
        return FLATPAK_ID_RE.fullmatch(pkg_id) is not None
    if kind == "apt":
        return APT_PKG_RE.fullmatch(pkg_id) is not None
    return False


def is_valid_pm_version(version: object) -> bool:
    """Validate an optional package-manager pinned version string."""
    return isinstance(version, str) and PM_VERSION_RE.fullmatch(version) is not None


def is_valid_deb_package_name(name: object) -> bool:
    """Validate a Debian package name."""
    return isinstance(name, str) and APT_PKG_RE.fullmatch(name) is not None
