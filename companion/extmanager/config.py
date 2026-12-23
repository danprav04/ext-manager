"""Configuration paths, exit codes, secret redaction, and hardened config loading (v2)."""

from __future__ import annotations

import base64
import binascii
import json
import os
import platform as _platform
import re
import stat
import sys
from typing import Any, Dict, List, Optional, Tuple

from .validation import (
    is_allowed_update_url,
    is_valid_api_base_url,
    is_valid_extension_id,
    is_valid_r2_public_host,
)

LINUX_INSTALL_DIR = "/opt/extmanager"
LINUX_HELPER_WRAPPER_PATH = "/opt/extmanager/policy-helper"
LINUX_HELPER_PATH = LINUX_HELPER_WRAPPER_PATH
LINUX_CONFIG_PATH = "/opt/extmanager/config.json"
LINUX_POLICY_LOCK_PATH = "/opt/extmanager/policy.lock"
LINUX_HELPER_JTIS_PATH = "/opt/extmanager/used_jtis.json"
LINUX_CHROME_POLICY_PATH = "/etc/opt/chrome/policies/managed/ext_manager.json"
LINUX_CHROMIUM_POLICY_PATH = "/etc/chromium/policies/managed/ext_manager.json"
LINUX_POLICY_PATHS: Dict[str, str] = {
    "chrome": LINUX_CHROME_POLICY_PATH,
    "chromium": LINUX_CHROMIUM_POLICY_PATH,
}
LINUX_PYTHON_BIN = "/usr/bin/python3"

# Windows elevated helper exit-code-only contract:
#   0  = ok, changed=True
#   2  = ok, changed=False
#   10..32 = specific NativeErrorCode (avoids 1, 126, 127 used by Python/pkexec/shell)
EXIT_OK_CHANGED = 0
EXIT_OK_UNCHANGED = 2

ERROR_TO_EXIT_CODE: Dict[str, int] = {
    "INVALID_REQUEST": 10,
    "INVALID_EXTENSION_ID": 11,
    "INVALID_UPDATE_URL": 12,
    "ELEVATION_DENIED": 13,
    "ELEVATION_UNAVAILABLE": 14,
    "POLICY_WRITE_FAILED": 15,
    "UNSUPPORTED_PLATFORM": 16,
    "INTERNAL": 17,
    "INVALID_TICKET": 18,
    "SIGNATURE_INVALID": 19,
    "TICKET_EXPIRED": 20,
    "TICKET_REPLAYED": 21,
    "DOWNGRADE_BLOCKED": 22,
    "HASH_MISMATCH": 23,
    "BUSY": 24,
    "INSTALL_FAILED": 25,
    "CONSENT_DENIED": 26,
    "CONSENT_UI_UNAVAILABLE": 27,
    "DOWNLOAD_FAILED": 28,
    "REDIRECT_BLOCKED": 29,
    "ARCHIVE_UNSAFE": 30,
    "LAUNCH_FAILED": 31,
    "NOT_INSTALLED": 32,
}
EXIT_CODE_TO_ERROR: Dict[int, str] = {v: k for k, v in ERROR_TO_EXIT_CODE.items()}

OWNER_CONFIG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\Z")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}\Z")
_TOOL_TOKEN_RE = re.compile(r"\btt_[A-Za-z0-9_-]{8,}\b")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")


class ConfigError(Exception):
    """Raised when companion configuration is missing, unsafe, or invalid."""


def redact_secrets(text: str) -> str:
    """Redact tool tokens and bearer credentials before writing to logs."""
    if not isinstance(text, str):
        return ""
    masked = _TOOL_TOKEN_RE.sub("tt_[REDACTED]", text)
    return _BEARER_RE.sub(r"\1[REDACTED]", masked)


def get_os_arch_platform() -> Tuple[str, str, Optional[str]]:
    """Return (os, arch, platform_id) matching NativePingResponse."""
    if sys.platform == "win32":
        os_name = "windows"
    elif sys.platform.startswith("linux"):
        os_name = "linux"
    else:
        os_name = "other"

    machine = (_platform.machine() or "").lower()
    if machine in ("x86_64", "amd64", "x64"):
        arch = "x64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    else:
        arch = "other"

    platform_id: Optional[str] = None
    if os_name == "windows" and arch in ("x64", "arm64"):
        platform_id = f"win-{arch}"
    elif os_name == "linux" and arch in ("x64", "arm64"):
        platform_id = f"linux-{arch}"
    return os_name, arch, platform_id


def get_platform_name() -> str:
    """Return 'windows', 'linux', or 'other'."""
    return get_os_arch_platform()[0]


def get_windows_install_dir() -> str:
    """Return the default Windows install directory under ProgramFiles."""
    program_files = os.environ.get("ProgramFiles") or r"C:\Program Files"
    return os.path.join(program_files, "ExtManager")


def get_default_config_path() -> str:
    """Return the default installer-owned config.json path for the current OS."""
    if sys.platform == "win32":
        return os.path.join(get_windows_install_dir(), "config.json")
    return LINUX_CONFIG_PATH


def get_default_helper_path() -> str:
    """Return the default installed privileged helper path for the current OS."""
    if sys.platform == "win32":
        return os.path.join(get_windows_install_dir(), "policy_helper.py")
    return LINUX_HELPER_WRAPPER_PATH


def get_default_helper_lock_path() -> str:
    """Return the default lockfile path used by policy_helper.py."""
    if sys.platform == "win32":
        return os.path.join(get_windows_install_dir(), "policy.lock")
    return LINUX_POLICY_LOCK_PATH


def get_default_helper_jtis_path() -> str:
    """Return the default privileged used-JTI store path for replay protection."""
    if sys.platform == "win32":
        return os.path.join(get_windows_install_dir(), "used_jtis.json")
    return LINUX_HELPER_JTIS_PATH


def verify_linux_owned_by_root_not_writable(path: str, *, expect_dir: bool = False) -> None:
    """Verify a Linux file or directory is owned by root and not group/world-writable."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ConfigError(f"Cannot stat required path: {path}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise ConfigError(f"Refusing symlink path: {path}")
    if expect_dir:
        if not stat.S_ISDIR(st.st_mode):
            raise ConfigError(f"Expected directory: {path}")
    elif not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"Expected regular file: {path}")
    if st.st_uid != 0:
        raise ConfigError(f"Path must be owned by root (uid 0): {path}")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ConfigError(f"Path must not be group- or world-writable: {path}")


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key}")
        obj[key] = value
    return obj


def _reject_json_constants(val: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {val}")


def decode_pubkey_b64(raw: str) -> bytes:
    """Decode a base64 or base64url 32-byte raw Ed25519 public key strictly."""
    if not isinstance(raw, str) or not raw:
        raise ConfigError("Signing public key must be a non-empty string")
    cleaned = raw.strip()
    if any(ch.isspace() for ch in cleaned):
        raise ConfigError("Signing public key must not contain whitespace")
    # Support both standard base64 (+/) and base64url (-_), padded or unpadded.
    normalized = cleaned.replace("-", "+").replace("_", "/")
    pad_len = (-len(normalized)) % 4
    if pad_len == 3:
        raise ConfigError("Invalid base64 length for signing public key")
    try:
        decoded = base64.b64decode(normalized + ("=" * pad_len), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConfigError("Invalid base64 encoding for signing public key") from exc
    if len(decoded) != 32:
        raise ConfigError("Ed25519 public key must decode to exactly 32 bytes")
    return decoded


def load_strict_json_file(path: str, max_bytes: int = 262144) -> Dict[str, Any]:
    """Load a JSON object strictly, rejecting symlinks, oversize files, and duplicate keys."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise ConfigError(f"Refusing symlink JSON file: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"Expected regular JSON file: {path}")
    if st.st_size > max_bytes:
        raise ConfigError(f"JSON file exceeds size limit ({max_bytes} bytes): {path}")

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        raw = fh.read(max_bytes + 1)

    if len(raw.encode("utf-8")) > max_bytes:
        raise ConfigError(f"JSON file exceeds size limit ({max_bytes} bytes): {path}")

    return parse_strict_json_text(raw, source=path)


def parse_strict_json_text(raw: str, *, source: str = "<input>") -> Dict[str, Any]:
    """Parse a JSON object string rejecting duplicate keys and NaN/Infinity."""
    try:
        data = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constants,
        )
    except (ValueError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Invalid JSON in {source}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"Expected JSON object in {source}")
    return data


def parse_config(data: Dict[str, Any]) -> Dict[str, Any]:
    """Validate and normalize companion configuration (v2)."""
    raw_owners = data.get("allowed_github_owners", [])
    if not isinstance(raw_owners, list):
        raise ConfigError("allowed_github_owners must be a list of strings")

    owners: List[str] = []
    for item in raw_owners:
        if not isinstance(item, str) or not OWNER_CONFIG_RE.fullmatch(item):
            raise ConfigError("Invalid GitHub owner entry in configuration")
        lowered = item.lower()
        if lowered not in owners:
            owners.append(lowered)

    raw_keys = data.get("signing_keys", {})
    if not isinstance(raw_keys, dict):
        raise ConfigError("signing_keys must be an object mapping kid -> base64 pubkey")
    signing_keys: Dict[str, bytes] = {}
    for kid, b64_val in raw_keys.items():
        if not isinstance(kid, str) or not KEY_ID_RE.fullmatch(kid):
            raise ConfigError("Invalid key id in signing_keys")
        signing_keys[kid] = decode_pubkey_b64(b64_val)

    r2_raw = data.get("r2_public_host")
    r2_public_host: Optional[str] = None
    if r2_raw is not None and r2_raw != "":
        if not is_valid_r2_public_host(r2_raw):
            raise ConfigError("r2_public_host must be a valid non-IP hostname")
        r2_public_host = r2_raw.strip().lower()

    api_raw = data.get("api_base_url")
    api_base_url: Optional[str] = None
    if api_raw is not None and api_raw != "":
        if not is_valid_api_base_url(api_raw):
            raise ConfigError("api_base_url must be a valid HTTPS origin")
        api_base_url = api_raw.rstrip("/")

    browser = data.get("browser", "chrome")
    if not isinstance(browser, str) or browser not in LINUX_POLICY_PATHS:
        raise ConfigError("browser must be 'chrome' or 'chromium'")

    helper_path: Optional[str] = data.get("helper_path")
    if helper_path is not None and (
        not isinstance(helper_path, str) or not os.path.isabs(helper_path)
    ):
        raise ConfigError("helper_path must be an absolute path string")

    mgr_id_raw = data.get("manager_extension_id")
    manager_extension_id: Optional[str] = None
    if mgr_id_raw is not None and mgr_id_raw != "":
        if not is_valid_extension_id(mgr_id_raw):
            raise ConfigError("manager_extension_id must be a valid 32-char a-p extension ID")
        manager_extension_id = mgr_id_raw

    mgr_url_raw = data.get("manager_update_url")
    manager_update_url: Optional[str] = None
    if mgr_url_raw is not None and mgr_url_raw != "":
        if not is_allowed_update_url(
            mgr_url_raw,
            allowed_owners=owners,
            r2_public_host=r2_public_host,
        ):
            raise ConfigError("manager_update_url must be a valid allowlisted HTTPS update URL")
        manager_update_url = mgr_url_raw

    return {
        "allowed_github_owners": owners,
        "signing_keys": signing_keys,
        "r2_public_host": r2_public_host,
        "api_base_url": api_base_url,
        "browser": browser,
        "policy_path": LINUX_POLICY_PATHS[browser],
        "helper_path": helper_path,
        "manager_extension_id": manager_extension_id,
        "manager_update_url": manager_update_url,
    }


def load_config(
    config_path: Optional[str] = None,
    *,
    require_root_owned: bool = False,
) -> Dict[str, Any]:
    """Load and validate config.json from the specified or platform-default path."""
    path = config_path if config_path is not None else get_default_config_path()
    if require_root_owned and sys.platform.startswith("linux"):
        verify_linux_owned_by_root_not_writable(path, expect_dir=False)
        parent = os.path.dirname(os.path.abspath(path))
        verify_linux_owned_by_root_not_writable(parent, expect_dir=True)
    elif sys.platform == "win32":
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise ConfigError(f"Refusing symlink config path: {path}")

    raw = load_strict_json_file(path)
    return parse_config(raw)
