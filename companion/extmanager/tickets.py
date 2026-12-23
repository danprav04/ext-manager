"""Ed25519 signed install and companion-update ticket verification."""

from __future__ import annotations

import base64
import binascii
import re
import time
from typing import Any, Dict, Mapping, Optional, Sequence

from . import ed25519
from .config import ConfigError, KEY_ID_RE, decode_pubkey_b64, parse_strict_json_text
from .validation import (
    MAX_ARTIFACT_SIZE_BYTES,
    MAX_LAUNCH_ARGS,
    is_allowed_download_url,
    is_allowed_update_url,
    is_safe_cli_shim_name,
    is_safe_filename,
    is_safe_launch_arg,
    is_safe_relative_path,
    is_valid_deb_package_name,
    is_valid_item_id,
    is_valid_package_id,
    is_valid_pm_version,
    is_valid_semver,
    is_valid_sha256,
)

TICKET_DOMAIN_PREFIX = b"extmgr-ticket-v1\n"
MAX_TICKET_TTL_SECONDS = 900
MAX_CLOCK_SKEW_SECONDS = 60
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+\Z")
_ENVELOPE_KEYS = frozenset({"payload_b64", "sig_b64", "kid"})
_VALID_OPS = ("install", "update", "uninstall")
_VALID_PLATFORMS = ("win-x64", "win-arm64", "linux-x64", "linux-arm64")
_VALID_STRATEGIES = ("portable_archive", "single_binary", "installer", "package_manager")
_VALID_ARCHIVE_FORMATS = ("zip", "tar.gz")
_VALID_INSTALLER_KINDS = ("msi", "exe", "deb")
_VALID_PM_KINDS = ("winget", "flatpak", "apt")


class TicketError(Exception):
    """Raised when a signed ticket fails format, signature, freshness, or field validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _is_strict_int(val: Any) -> bool:
    return type(val) is int  # pylint: disable=unidiomatic-typecheck


def _decode_b64url(text: str) -> bytes:
    """Decode unpadded base64url strictly."""
    if not isinstance(text, str) or not text or _B64URL_RE.fullmatch(text) is None:
        raise ValueError("Invalid base64url string")
    pad_len = (-len(text)) % 4
    if pad_len == 3:
        raise ValueError("Invalid base64url length")
    try:
        return base64.urlsafe_b64decode(text + ("=" * pad_len))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64url encoding") from exc


def _has_ctrl(text: str) -> bool:
    return any(ord(ch) < 0x20 or (0x7F <= ord(ch) <= 0x9F) for ch in text)


def _normalize_keyring(keyring: Mapping[str, Any]) -> Dict[str, bytes]:
    normalized: Dict[str, bytes] = {}
    for kid, key in keyring.items():
        if not isinstance(kid, str) or KEY_ID_RE.fullmatch(kid) is None:
            continue
        if isinstance(key, (bytes, bytearray, memoryview)) and len(key) == 32:
            normalized[kid] = bytes(key)
        elif isinstance(key, str):
            try:
                normalized[kid] = decode_pubkey_b64(key)
            except ConfigError:
                continue
    return normalized


def _validate_artifact(
    artifact: Any,
    platform: str,
    *,
    allowed_owners: Optional[Sequence[str]],
    r2_public_host: Optional[str],
) -> None:
    if not isinstance(artifact, dict):
        raise TicketError("INVALID_TICKET", "artifact must be an object")

    strategy = artifact.get("strategy")
    if strategy not in _VALID_STRATEGIES:
        raise TicketError("INVALID_TICKET", "Invalid artifact strategy")

    version = artifact.get("version")
    if not is_valid_semver(version):
        raise TicketError("INVALID_TICKET", "Invalid artifact version")

    size_bytes = artifact.get("size_bytes")
    if size_bytes is not None:
        if not _is_strict_int(size_bytes) or size_bytes <= 0 or size_bytes > MAX_ARTIFACT_SIZE_BYTES:
            raise TicketError("INVALID_TICKET", "Invalid artifact size_bytes")

    launch_args = artifact.get("launch_args", [])
    if not isinstance(launch_args, list) or len(launch_args) > MAX_LAUNCH_ARGS:
        raise TicketError("INVALID_TICKET", "Invalid launch_args")
    for arg in launch_args:
        if not is_safe_launch_arg(arg):
            raise TicketError("INVALID_TICKET", "Unsafe launch argument in ticket")

    if not isinstance(artifact.get("create_shortcut", False), bool):
        raise TicketError("INVALID_TICKET", "create_shortcut must be boolean")

    cli_shim = artifact.get("cli_shim_name")
    if cli_shim is not None and not is_safe_cli_shim_name(cli_shim):
        raise TicketError("INVALID_TICKET", "Invalid cli_shim_name")

    is_win = platform.startswith("win-")

    if strategy in ("portable_archive", "single_binary", "installer"):
        url = artifact.get("url")
        if not is_allowed_download_url(
            url,
            allowed_owners=allowed_owners,
            r2_public_host=r2_public_host,
            allow_cws_update_url=False,
        ):
            raise TicketError("INVALID_UPDATE_URL", "Artifact download URL is not allowed by policy")

        if not is_valid_sha256(artifact.get("sha256")):
            raise TicketError("INVALID_TICKET", "Artifact sha256 is missing or invalid")

        filename = artifact.get("filename")
        if filename is not None and not is_safe_filename(filename):
            raise TicketError("INVALID_TICKET", "Invalid artifact filename")

        if strategy == "portable_archive":
            if artifact.get("archive_format") not in _VALID_ARCHIVE_FORMATS:
                raise TicketError("INVALID_TICKET", "Invalid archive_format")
            if not is_safe_relative_path(artifact.get("entrypoint")):
                raise TicketError("INVALID_TICKET", "Invalid archive entrypoint")
        elif strategy == "single_binary":
            candidate = filename if filename is not None else artifact.get("entrypoint")
            if not is_safe_filename(candidate):
                raise TicketError("INVALID_TICKET", "single_binary requires a safe filename")
        elif strategy == "installer":
            if not is_safe_filename(filename):
                raise TicketError("INVALID_TICKET", "installer requires a safe filename")
            kind = artifact.get("installer_kind")
            if kind not in _VALID_INSTALLER_KINDS:
                raise TicketError("INVALID_TICKET", "Invalid installer_kind")
            if is_win and kind not in ("msi", "exe"):
                raise TicketError("INVALID_TICKET", "Windows installer_kind must be msi or exe")
            if not is_win and kind != "deb":
                raise TicketError("INVALID_TICKET", "Linux installer_kind must be deb")
            if kind == "deb":
                if not is_valid_deb_package_name(artifact.get("deb_package")):
                    raise TicketError("INVALID_TICKET", "Invalid deb_package name")
    else:
        pm_kind = artifact.get("pm_kind")
        if pm_kind not in _VALID_PM_KINDS:
            raise TicketError("INVALID_TICKET", "Invalid pm_kind")
        if is_win and pm_kind != "winget":
            raise TicketError("INVALID_TICKET", "Windows pm_kind must be winget")
        if not is_win and pm_kind not in ("flatpak", "apt"):
            raise TicketError("INVALID_TICKET", "Linux pm_kind must be flatpak or apt")
        if not is_valid_package_id(pm_kind, artifact.get("pm_package_id")):
            raise TicketError("INVALID_TICKET", "Invalid pm_package_id")
        pm_ver = artifact.get("pm_version")
        if pm_ver is not None and not is_valid_pm_version(pm_ver):
            raise TicketError("INVALID_TICKET", "Invalid pm_version")


def verify_ticket(
    envelope: Any,
    keyring: Mapping[str, Any],
    *,
    expected_kind: str,
    expected_platform: str,
    allowed_owners: Optional[Sequence[str]] = None,
    r2_public_host: Optional[str] = None,
    now: Optional[int] = None,
    used_jtis: Optional[Mapping[str, int]] = None,
) -> Dict[str, Any]:
    """Verify an Ed25519 SignedTicketEnvelope and re-validate every payload field."""
    if not isinstance(envelope, dict) or set(envelope.keys()) != _ENVELOPE_KEYS:
        raise TicketError("INVALID_TICKET", "Malformed ticket envelope")

    payload_b64 = envelope.get("payload_b64")
    sig_b64 = envelope.get("sig_b64")
    kid = envelope.get("kid")
    if (
        not isinstance(payload_b64, str)
        or not isinstance(sig_b64, str)
        or not isinstance(kid, str)
        or not payload_b64
        or not sig_b64
        or not kid
    ):
        raise TicketError("INVALID_TICKET", "Ticket envelope fields must be non-empty strings")

    try:
        signed_bytes = TICKET_DOMAIN_PREFIX + payload_b64.encode("ascii")
    except UnicodeEncodeError as exc:
        raise TicketError("INVALID_TICKET", "payload_b64 must be ASCII") from exc

    norm_keys = _normalize_keyring(keyring)
    pubkey = norm_keys.get(kid)
    if pubkey is None:
        raise TicketError("SIGNATURE_INVALID", "Unknown signing key id")

    try:
        sig_bytes = _decode_b64url(sig_b64)
    except ValueError as exc:
        raise TicketError("SIGNATURE_INVALID", "Malformed ticket signature encoding") from exc
    if len(sig_bytes) != 64:
        raise TicketError("SIGNATURE_INVALID", "Invalid ticket signature length")

    if not ed25519.verify(pubkey, signed_bytes, sig_bytes):
        raise TicketError("SIGNATURE_INVALID", "Ticket signature verification failed")

    # Decode strict JSON payload.
    try:
        payload_bytes = _decode_b64url(payload_b64)
        payload_text = payload_bytes.decode("utf-8", errors="strict")
        payload = parse_strict_json_text(payload_text, source="ticket")
    except (ValueError, UnicodeDecodeError, ConfigError) as exc:
        raise TicketError("INVALID_TICKET", "Ticket payload is not valid JSON") from exc

    if not _is_strict_int(payload.get("v")) or payload["v"] != 1:
        raise TicketError("INVALID_TICKET", "Unsupported ticket version")
    if payload.get("kind") != expected_kind:
        raise TicketError("INVALID_TICKET", "Unexpected ticket kind")
    if payload.get("kid") != kid:
        raise TicketError("INVALID_TICKET", "Ticket kid mismatch")

    platform = payload.get("platform")
    if platform not in _VALID_PLATFORMS or platform != expected_platform:
        raise TicketError("INVALID_TICKET", "Ticket platform does not match this device")

    jti = payload.get("jti")
    if not isinstance(jti, str) or not jti or len(jti) > 128 or _has_ctrl(jti):
        raise TicketError("INVALID_TICKET", "Invalid ticket jti")
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub or len(sub) > 254 or _has_ctrl(sub):
        raise TicketError("INVALID_TICKET", "Invalid ticket subject")

    iat = payload.get("iat")
    exp = payload.get("exp")
    if not _is_strict_int(iat) or not _is_strict_int(exp):
        raise TicketError("INVALID_TICKET", "Ticket timestamps must be integers")

    current_time = int(time.time()) if now is None else int(now)
    if iat > current_time + MAX_CLOCK_SKEW_SECONDS:
        raise TicketError("INVALID_TICKET", "Ticket issued-at time is in the future")
    if exp <= iat or (exp - iat) > MAX_TICKET_TTL_SECONDS:
        raise TicketError("INVALID_TICKET", "Ticket lifetime exceeds maximum allowed TTL")
    if exp <= current_time:
        raise TicketError("TICKET_EXPIRED", "Ticket has expired")

    if used_jtis is not None and jti in used_jtis:
        raise TicketError("TICKET_REPLAYED", "Ticket has already been used")

    if expected_kind == "item":
        op = payload.get("op")
        if op not in _VALID_OPS:
            raise TicketError("INVALID_TICKET", "Invalid ticket operation")
        if not isinstance(payload.get("allow_downgrade", False), bool):
            raise TicketError("INVALID_TICKET", "allow_downgrade must be boolean")

        item = payload.get("item")
        if not isinstance(item, dict):
            raise TicketError("INVALID_TICKET", "Ticket item must be an object")
        item_type = item.get("type")
        if item_type not in ("chrome_extension", "utility_app"):
            raise TicketError("INVALID_TICKET", "Invalid item type")
        item_id = item.get("id")
        if not is_valid_item_id(item_id, item_type):
            err_code = "INVALID_EXTENSION_ID" if item_type == "chrome_extension" else "INVALID_TICKET"
            raise TicketError(err_code, "Invalid item id")
        item_name = item.get("name")
        if not isinstance(item_name, str) or not item_name or len(item_name) > 200 or "\x00" in item_name:
            raise TicketError("INVALID_TICKET", "Invalid item name")
        item_version = item.get("version")
        if not isinstance(item_version, str) or len(item_version) > 64 or _has_ctrl(item_version):
            raise TicketError("INVALID_TICKET", "Invalid item version")

        if item_type == "chrome_extension":
            if payload.get("artifact") is not None:
                raise TicketError("INVALID_TICKET", "chrome_extension ticket must not contain artifact")
            chrome = payload.get("chrome")
            if not isinstance(chrome, dict):
                raise TicketError("INVALID_TICKET", "chrome_extension ticket requires chrome object")
            update_url = chrome.get("update_xml_url")
            if not is_allowed_update_url(
                update_url,
                allowed_owners=allowed_owners,
                r2_public_host=r2_public_host,
            ):
                raise TicketError("INVALID_UPDATE_URL", "Extension update URL is not allowed by policy")
        else:
            if payload.get("chrome") is not None:
                raise TicketError("INVALID_TICKET", "utility_app ticket must not contain chrome")
            artifact = payload.get("artifact")
            if op in ("install", "update") or artifact is not None:
                _validate_artifact(
                    artifact,
                    platform,
                    allowed_owners=allowed_owners,
                    r2_public_host=r2_public_host,
                )

    elif expected_kind == "companion_update":
        if not is_valid_semver(payload.get("version")):
            raise TicketError("INVALID_TICKET", "Invalid companion update version")
        if not is_allowed_download_url(
            payload.get("url"),
            allowed_owners=allowed_owners,
            r2_public_host=r2_public_host,
            allow_cws_update_url=False,
        ):
            raise TicketError("INVALID_UPDATE_URL", "Companion update URL is not allowed by policy")
        if not is_valid_sha256(payload.get("sha256")):
            raise TicketError("INVALID_TICKET", "Invalid companion update sha256")
        size_bytes = payload.get("size_bytes")
        if size_bytes is not None:
            if not _is_strict_int(size_bytes) or size_bytes <= 0 or size_bytes > MAX_ARTIFACT_SIZE_BYTES:
                raise TicketError("INVALID_TICKET", "Invalid companion update size_bytes")
    else:
        raise TicketError("INVALID_TICKET", "Unknown expected ticket kind")

    return payload
