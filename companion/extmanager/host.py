"""Unprivileged Chrome Native Messaging host loop (v2) and elevation dispatcher."""

from __future__ import annotations

import base64
import json
import logging
import logging.handlers
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from typing import Any, BinaryIO, Callable, Dict, List, Optional, Tuple

from . import __version__
from .config import (
    ERROR_TO_EXIT_CODE,
    EXIT_CODE_TO_ERROR,
    EXIT_OK_CHANGED,
    EXIT_OK_UNCHANGED,
    LINUX_CHROME_POLICY_PATH,
    LINUX_INSTALL_DIR,
    LINUX_PYTHON_BIN,
    ConfigError,
    get_default_config_path,
    get_default_helper_path,
    get_os_arch_platform,
    load_config,
    redact_secrets,
    verify_linux_owned_by_root_not_writable,
)
from .consent import (
    ConsentUnavailableError,
    detect_consent_ui,
    request_consent,
    show_notice_dialog,
)
from .downloader import DownloadError, download_and_verify
from .installer import (
    InstallError,
    check_anti_rollback,
    install_utility_app,
    launch_app,
    open_app_folder,
    uninstall_utility_app,
)
from .policy_linux import PolicyError, list_entries_from_policy
from .policy_windows import list_entries_from_registry
from .protocol import (
    ProtocolError,
    configure_stdio_binary,
    make_error_response,
    make_progress_event,
    parse_request,
    read_message,
    write_message,
)
from .state import LockBusyError, StateStore
from .tickets import TicketError, verify_ticket
from .validation import (
    compare_versions,
    is_allowed_update_url,
    is_valid_extension_id,
    is_valid_item_id,
)

ELEVATION_TIMEOUT_SECONDS = 180
_VALID_ERROR_CODES = frozenset(EXIT_CODE_TO_ERROR.values())
_POLKIT_AGENT_NAMES = (
    "polkit-gnome-authentication-agent-1",
    "polkit-kde-authentication-agent-1",
    "lxpolkit",
    "lxqt-policykit-agent",
    "xfce-polkit",
    "mate-polkit",
    "gnome-shell",
    "plasmashell",
    "cinnamon",
)
ProgressEmitter = Callable[[Dict[str, Any]], None]


class _RedactingFilter(logging.Filter):
    """Ensure tool tokens and bearer credentials never hit log files or stderr."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            redacted = redact_secrets(rendered)
            if redacted != rendered:
                record.msg = redacted
                record.args = ()
        except Exception:  # pylint: disable=broad-except
            pass
        return True


def _get_log_file_path() -> str:
    """Return a per-user log path in the OS user data directory."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(
            os.path.expanduser("~"), "AppData", "Local"
        )
        return os.path.join(base, "ExtManager", "host.log")
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg and os.path.isabs(xdg):
        base = xdg
    else:
        base = os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "extmanager", "host.log")


def configure_logger(log_path: Optional[str] = None) -> logging.Logger:
    """Set up rotating file logger + stderr handler (NEVER stdout), with secret redaction."""
    logger = logging.getLogger("extmanager.host")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    logger.propagate = False
    redactor = _RedactingFilter()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")

    if log_path is None:
        log_path = _get_log_file_path()
    try:
        os.makedirs(os.path.dirname(log_path), mode=0o700, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            log_path,
            maxBytes=512 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        fh.setFormatter(formatter)
        fh.addFilter(redactor)
        logger.addHandler(fh)
    except OSError:
        logger.addHandler(logging.NullHandler())

    if sys.stderr is not None:
        stderr_handler = logging.StreamHandler(sys.stderr)
        stderr_handler.setFormatter(formatter)
        stderr_handler.addFilter(redactor)
        logger.addHandler(stderr_handler)
    return logger


def detect_polkit_agent() -> Optional[bool]:
    """Detect whether a desktop polkit authentication agent appears to be running on Linux."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(os.path.join("/proc", entry, "comm"), "r", encoding="utf-8") as fh:
                    comm = fh.read().strip()
                if comm in _POLKIT_AGENT_NAMES:
                    return True
            except OSError:
                continue
        return False
    except OSError:
        return False


def detect_chrome_variant(configured_browser: str = "chrome") -> str:
    """Best-effort detection of Chrome/Chromium installation variant."""
    if sys.platform == "win32":
        for candidate in (
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), r"Google\Chrome\Application\chrome.exe"),
            os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), r"Google\Chrome\Application\chrome.exe"),
        ):
            if os.path.exists(candidate):
                return "chrome"
        return "unknown"

    if sys.platform.startswith("linux"):
        if configured_browser == "chromium":
            if shutil.which("chromium") or shutil.which("chromium-browser"):
                return "chromium"
            if os.path.exists("/snap/bin/chromium"):
                return "snap"
            if os.path.exists("/var/lib/flatpak/app/org.chromium.Chromium"):
                return "flatpak"
            return "unknown"
        if shutil.which("google-chrome") or shutil.which("google-chrome-stable"):
            return "chrome"
        if shutil.which("chromium") or shutil.which("chromium-browser"):
            return "chromium"
        if os.path.exists("/snap/bin/chromium"):
            return "snap"
        if os.path.exists("/var/lib/flatpak/app/com.google.Chrome"):
            return "flatpak"
        return "unknown"

    return "unknown"


def detect_policy_writable(os_name: str, policy_path: str) -> bool:
    """Return True if the policy target is directly writable by the current process."""
    if os_name == "linux":
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            return True
        if os.path.exists(policy_path):
            return os.access(policy_path, os.W_OK)
        parent = os.path.dirname(policy_path)
        return os.path.isdir(parent) and os.access(parent, os.W_OK)
    if os_name == "windows":
        try:
            import ctypes  # pylint: disable=import-outside-toplevel

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:  # pylint: disable=broad-except
            return False
    return False


def _ps_quote(value: str) -> str:
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise ValueError("Invalid control character in Windows path")
    return "'" + value.replace("'", "''") + "'"


def _ps_arg_quote(value: str) -> str:
    if any(ch in value for ch in ("\x00", "\r", "\n", '"')):
        raise ValueError("Invalid character in Windows argument")
    return _ps_quote('"' + value + '"')


def _is_valid_helper_response(data: Any) -> bool:
    if not isinstance(data, dict) or not isinstance(data.get("ok"), bool):
        return False
    if data["ok"]:
        return isinstance(data.get("action"), str) and isinstance(data.get("changed"), bool)
    return data.get("error") in _VALID_ERROR_CODES and isinstance(data.get("message"), str)


def _parse_linux_helper_output(stdout: str, returncode: int) -> Dict[str, Any]:
    lines = [line.strip() for line in (stdout or "").splitlines() if line.strip()]
    if lines:
        try:
            parsed = json.loads(lines[-1])
            if _is_valid_helper_response(parsed):
                return parsed
        except (ValueError, json.JSONDecodeError):
            pass
    if returncode == EXIT_OK_CHANGED:
        return {"ok": True, "changed": True}
    if returncode == EXIT_OK_UNCHANGED:
        return {"ok": True, "changed": False}
    code = EXIT_CODE_TO_ERROR.get(returncode, "POLICY_WRITE_FAILED")
    return make_error_response(code, f"Policy helper failed with exit code {returncode}")


def _map_windows_exit_code(returncode: int, action: str) -> Dict[str, Any]:
    """Interpret Windows elevated helper strictly by exit code (NO result file read!)."""
    if returncode == EXIT_OK_CHANGED:
        return {"ok": True, "action": action, "changed": True}
    if returncode == EXIT_OK_UNCHANGED:
        return {"ok": True, "action": action, "changed": False}
    if returncode == 126:
        return make_error_response("ELEVATION_DENIED", "Elevation was denied or cancelled")
    if returncode == 127:
        return make_error_response("ELEVATION_UNAVAILABLE", "Python interpreter for policy helper not found")
    code = EXIT_CODE_TO_ERROR.get(returncode, "POLICY_WRITE_FAILED")
    return make_error_response(code, f"Policy helper exited with code {returncode}")


def _resolve_safe_linux_helper_path(configured: Optional[str]) -> str:
    default_path = get_default_helper_path()
    if not configured:
        return default_path
    real_install = os.path.realpath(LINUX_INSTALL_DIR)
    real_cfg = os.path.realpath(configured)
    try:
        if os.path.commonpath([real_install, real_cfg]) != real_install:
            return default_path
    except ValueError:
        return default_path
    return configured


class NativeHost:
    """Dispatches v2 Native Messaging requests with ticket verification and consent UI."""

    def __init__(
        self,
        *,
        config_path: Optional[str] = None,
        platform_name: Optional[str] = None,
        platform_id: Optional[str] = None,
        arch_name: Optional[str] = None,
        allowed_owners: Optional[List[str]] = None,
        signing_keys: Optional[Dict[str, bytes]] = None,
        r2_public_host: Optional[str] = None,
        api_base_url: Optional[str] = None,
        manager_extension_id: Optional[str] = None,
        manager_update_url: Optional[str] = None,
        policy_path: Optional[str] = None,
        helper_path: Optional[str] = None,
        python_path: Optional[str] = None,
        managed_root: Optional[str] = None,
        log_path: Optional[str] = None,
        logger: Optional[logging.Logger] = None,
        consent_fn: Optional[Callable[..., bool]] = None,
    ) -> None:
        det_os, det_arch, det_plat = get_os_arch_platform()
        self.os_name = platform_name if platform_name is not None else det_os
        self.arch_name = arch_name if arch_name is not None else det_arch
        if platform_id is not None:
            self.platform_id: Optional[str] = platform_id
        elif platform_name is None:
            self.platform_id = det_plat
        elif platform_name == "linux":
            self.platform_id = "linux-x64"
        elif platform_name == "windows":
            self.platform_id = "win-x64"
        else:
            self.platform_id = None

        self.log_path = log_path if log_path is not None else _get_log_file_path()
        self.logger = logger if logger is not None else configure_logger(self.log_path)
        self.config_path = config_path if config_path is not None else get_default_config_path()
        self.state = StateStore(managed_root=managed_root)
        self._consent_fn = consent_fn if consent_fn is not None else request_consent

        cfg_owners: List[str] = []
        cfg_keys: Dict[str, bytes] = {}
        cfg_r2: Optional[str] = None
        cfg_api: Optional[str] = None
        cfg_mgr_id: Optional[str] = None
        cfg_mgr_url: Optional[str] = None
        cfg_browser = "chrome"
        cfg_policy_path = LINUX_CHROME_POLICY_PATH
        cfg_helper_path: Optional[str] = None
        self._config_error: Optional[str] = None

        if os.path.exists(self.config_path):
            try:
                cfg = load_config(
                    self.config_path,
                    require_root_owned=(self.os_name == "linux" and config_path is None),
                )
                cfg_owners = cfg["allowed_github_owners"]
                cfg_keys = cfg["signing_keys"]
                cfg_r2 = cfg["r2_public_host"]
                cfg_api = cfg["api_base_url"]
                cfg_mgr_id = cfg.get("manager_extension_id")
                cfg_mgr_url = cfg.get("manager_update_url")
                cfg_browser = cfg["browser"]
                cfg_policy_path = cfg["policy_path"]
                cfg_helper_path = cfg.get("helper_path")
            except ConfigError as exc:
                self._config_error = str(exc)
                self.logger.warning("Unsafe or invalid config %s: %s", self.config_path, exc)

        self.browser = cfg_browser
        self.allowed_owners = list(allowed_owners) if allowed_owners is not None else cfg_owners
        self.signing_keys = dict(signing_keys) if signing_keys is not None else cfg_keys
        self.r2_public_host = r2_public_host if r2_public_host is not None else cfg_r2
        self.api_base_url = api_base_url if api_base_url is not None else cfg_api
        self.manager_extension_id = (
            manager_extension_id if manager_extension_id is not None else cfg_mgr_id
        )
        self.manager_update_url = (
            manager_update_url if manager_update_url is not None else cfg_mgr_url
        )
        self.policy_path = policy_path if policy_path is not None else cfg_policy_path
        if helper_path is not None:
            self.helper_path = helper_path
        elif self.os_name == "linux":
            self.helper_path = _resolve_safe_linux_helper_path(cfg_helper_path)
        else:
            self.helper_path = get_default_helper_path()
        self.python_path = python_path if python_path is not None else (
            LINUX_PYTHON_BIN if self.os_name == "linux" else sys.executable
        )

    def handle_request(
        self,
        raw: Any,
        *,
        emit_progress: Optional[ProgressEmitter] = None,
    ) -> Dict[str, Any]:
        """Validate and process one decoded v2 NativeRequest object."""
        raw_req_id = raw.get("reqId") if isinstance(raw, dict) and isinstance(raw.get("reqId"), str) else None
        try:
            req = parse_request(raw)
        except ProtocolError as exc:
            self.logger.warning("Rejected malformed request: %s", exc.message)
            return make_error_response(exc.code, exc.message, req_id=raw_req_id)

        req_id = req.get("reqId")
        action = req["action"]

        def _err(code: str, msg: str) -> Dict[str, Any]:
            return make_error_response(code, msg, req_id=req_id)

        def _progress(stage: str, msg: str, percent: Optional[int] = None) -> None:
            if emit_progress is not None:
                emit_progress(make_progress_event(stage, msg, percent=percent, req_id=req_id))

        def _attach_req_id(resp: Dict[str, Any]) -> Dict[str, Any]:
            if req_id is not None:
                resp["reqId"] = req_id
            return resp

        if action == "ping":
            return _attach_req_id(
                {
                    "ok": True,
                    "action": "ping",
                    "version": __version__,
                    "os": self.os_name,
                    "arch": self.arch_name,
                    "platform": self.platform_id,
                    "policyWritable": detect_policy_writable(self.os_name, self.policy_path),
                    "managedDir": self.state.managed_root,
                    "consentUi": detect_consent_ui(),
                    "polkitAgent": detect_polkit_agent(),
                    "chromeVariant": detect_chrome_variant(self.browser),
                    "keyIds": sorted(self.signing_keys.keys()),
                }
            )

        if action == "list":
            return _attach_req_id(self._handle_list())

        if action == "state":
            self.state.load()
            return _attach_req_id(
                {
                    "ok": True,
                    "action": "state",
                    "apps": self.state.list_apps(),
                    "managedExtensions": self.state.list_managed_extensions(),
                }
            )

        if action == "logs":
            limit = req.get("limit", 50)
            return _attach_req_id({"ok": True, "action": "logs", "lines": self._read_logs(limit)})

        if action == "launch":
            try:
                self.state.load()
                pid = launch_app(
                    req["itemId"],
                    state=self.state,
                    platform_name=self.os_name,
                    api_base_url=req.get("apiBaseUrl"),
                    tool_token=req.get("toolToken"),
                    configured_api_base_url=self.api_base_url,
                )
            except InstallError as exc:
                return _err(exc.code, exc.message)
            resp: Dict[str, Any] = {"ok": True, "action": "launch", "itemId": req["itemId"]}
            if pid is not None:
                resp["pid"] = pid
            return _attach_req_id(resp)

        if action == "open_folder":
            try:
                self.state.load()
                open_app_folder(req["itemId"], state=self.state, platform_name=self.os_name)
            except InstallError as exc:
                return _err(exc.code, exc.message)
            return _attach_req_id({"ok": True, "action": "open_folder", "itemId": req["itemId"]})

        # Mutating actions require supported platform + cross-process lock.
        if self.os_name not in ("linux", "windows") or not self.platform_id:
            return _err("UNSUPPORTED_PLATFORM", f"Unsupported platform: {self.os_name}")
        if self._config_error is not None and action in ("execute", "self_update"):
            return _err("INTERNAL", f"Invalid companion configuration: {self._config_error}")

        try:
            with self.state.lock(blocking=False):
                self.state.load()
                if action == "execute":
                    return _attach_req_id(self._handle_execute(req["ticket"], _progress))
                if action == "uninstall_revoked":
                    return _attach_req_id(
                        self._handle_uninstall_revoked(req["itemId"], req["itemType"], _progress)
                    )
                if action == "self_update":
                    return _attach_req_id(self._handle_self_update(req["ticket"], _progress))
        except LockBusyError:
            return _err("BUSY", "Another ExtManager operation is already in progress")

        return _err("INVALID_REQUEST", "Unsupported action")

    def _read_logs(self, limit: int) -> List[str]:
        if not os.path.isfile(self.log_path):
            return []
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            return []
        return [redact_secrets(line) for line in lines[-limit:]]

    def _handle_list(self) -> Dict[str, Any]:
        try:
            if self.os_name == "linux":
                entries = list_entries_from_policy(self.policy_path)
            elif self.os_name == "windows":
                entries = list_entries_from_registry()
            else:
                return make_error_response("UNSUPPORTED_PLATFORM", f"Unsupported platform: {self.os_name}")
        except PolicyError as exc:
            self.logger.error("Failed to list policy entries: %s", exc)
            return make_error_response("POLICY_WRITE_FAILED", str(exc))
        return {"ok": True, "action": "list", "entries": entries}

    def _require_consent(
        self,
        *,
        action: str,
        item_name: str,
        item_type: str,
        version: str,
        source: str,
        sha256: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        try:
            approved = bool(
                self._consent_fn(
                    action=action,
                    item_name=item_name,
                    item_type=item_type,
                    version=version,
                    platform=self.platform_id or self.os_name,
                    source=source,
                    sha256=sha256,
                )
            )
        except ConsentUnavailableError as exc:
            return make_error_response("CONSENT_UI_UNAVAILABLE", str(exc))
        if not approved:
            return make_error_response("CONSENT_DENIED", "User declined confirmation prompt")
        return None

    def _handle_execute(
        self,
        ticket: Dict[str, Any],
        progress: Callable[[str, str, Optional[int]], None],
    ) -> Dict[str, Any]:
        progress("verifying", "Verifying signed ticket", 5)
        try:
            payload = verify_ticket(
                ticket,
                self.signing_keys,
                expected_kind="item",
                expected_platform=self.platform_id or "",
                allowed_owners=self.allowed_owners,
                r2_public_host=self.r2_public_host,
                used_jtis=self.state.used_jtis,
            )
        except TicketError as exc:
            self.logger.warning("Ticket rejected: %s (%s)", exc.code, exc.message)
            return make_error_response(exc.code, exc.message)

        item = payload["item"]
        item_id = item["id"]
        item_type = item["type"]
        item_name = item["name"]
        op = payload["op"]

        # Anti-rollback check before consent prompt so user isn't prompted for a blocked downgrade.
        if item_type == "utility_app" and op in ("install", "update"):
            artifact = payload["artifact"]
            try:
                check_anti_rollback(
                    self.state.get_app(item_id),
                    artifact["version"],
                    allow_downgrade=bool(payload.get("allow_downgrade", False)),
                )
            except InstallError as exc:
                return make_error_response(exc.code, exc.message)

        if item_type == "chrome_extension":
            source = payload["chrome"]["update_xml_url"]
            sha256 = None
            version = item["version"]
        else:
            artifact = payload.get("artifact")
            if artifact is None:
                existing = self.state.get_app(item_id)
                source = f"managed:{item_id}"
                sha256 = existing.get("sha256") if existing else None
                version = existing.get("version", item["version"]) if existing else item["version"]
            elif artifact["strategy"] == "package_manager":
                source = f"{artifact['pm_kind']}:{artifact['pm_package_id']}"
                sha256 = None
                version = artifact["version"]
            else:
                source = artifact["url"]
                sha256 = artifact["sha256"]
                version = artifact["version"]

        progress("consent", "Waiting for native confirmation", 10)
        denied = self._require_consent(
            action=op,
            item_name=item_name,
            item_type=item_type,
            version=version,
            source=source,
            sha256=sha256,
        )
        if denied is not None:
            return denied

        if item_type == "chrome_extension":
            progress("installing", "Updating managed browser policy", 50)
            res = self._elevate_policy_helper("execute", ticket=ticket)
            if not res.get("ok"):
                return res
            if op == "uninstall":
                self.state.remove_managed_extension(item_id)
            else:
                self.state.add_managed_extension(item_id)
            self.state.record_jti(payload["jti"], payload["exp"])
            self.state.save()
            progress("finalizing", "Policy updated", 100)
            return {
                "ok": True,
                "action": "execute",
                "itemId": item_id,
                "itemType": item_type,
                "op": op,
                "changed": bool(res.get("changed", False)),
                "version": version,
                "requiresPolicyReload": True,
            }

        # utility_app
        try:
            if op == "uninstall":
                progress("installing", "Removing application", 50)
                changed = uninstall_utility_app(item_id, state=self.state)
                self.state.record_jti(payload["jti"], payload["exp"])
                self.state.save()
                progress("finalizing", "Uninstall complete", 100)
                return {
                    "ok": True,
                    "action": "execute",
                    "itemId": item_id,
                    "itemType": item_type,
                    "op": op,
                    "changed": bool(changed),
                }

            record = install_utility_app(
                payload,
                state=self.state,
                platform_name=self.os_name,
                allowed_owners=self.allowed_owners,
                r2_public_host=self.r2_public_host,
                progress_cb=lambda stage, msg, pct: progress(stage, msg, pct),
            )
            self.state.record_jti(payload["jti"], payload["exp"])
            self.state.save()
            return {
                "ok": True,
                "action": "execute",
                "itemId": item_id,
                "itemType": item_type,
                "op": op,
                "changed": True,
                "version": record["version"],
                "installPath": record["installPath"],
            }
        except InstallError as exc:
            return make_error_response(exc.code, exc.message)

    def _handle_uninstall_revoked(
        self,
        item_id: str,
        item_type: str,
        progress: Callable[[str, str, Optional[int]], None],
    ) -> Dict[str, Any]:
        if not is_valid_item_id(item_id, item_type):
            err_code = "INVALID_EXTENSION_ID" if item_type == "chrome_extension" else "INVALID_REQUEST"
            return make_error_response(err_code, "Invalid item id for itemType")

        if item_type == "chrome_extension":
            if item_id not in self.state.managed_extensions:
                return make_error_response("NOT_INSTALLED", "Extension is not managed by ExtManager")
            name = item_id
            version = "revoked"
            source = f"policy:{item_id}"
        else:
            rec = self.state.get_app(item_id)
            if rec is None:
                return make_error_response("NOT_INSTALLED", "Application is not installed")
            name = str(rec.get("name", item_id))
            version = str(rec.get("version", ""))
            source = str(rec.get("installPath", item_id))

        progress("consent", "Waiting for native confirmation", 10)
        denied = self._require_consent(
            action="uninstall",
            item_name=name,
            item_type=item_type,
            version=version,
            source=source,
        )
        if denied is not None:
            return denied

        progress("installing", "Removing revoked item", 50)
        if item_type == "chrome_extension":
            res = self._elevate_policy_helper("uninstall_revoked", extension_id=item_id)
            if not res.get("ok"):
                return res
            self.state.remove_managed_extension(item_id)
            self.state.save()
            progress("finalizing", "Removed revoked extension policy", 100)
            return {
                "ok": True,
                "action": "uninstall_revoked",
                "itemId": item_id,
                "itemType": item_type,
                "changed": bool(res.get("changed", False)),
            }

        try:
            changed = uninstall_utility_app(item_id, state=self.state)
        except InstallError as exc:
            return make_error_response(exc.code, exc.message)
        progress("finalizing", "Removed revoked application", 100)
        return {
            "ok": True,
            "action": "uninstall_revoked",
            "itemId": item_id,
            "itemType": item_type,
            "changed": bool(changed),
        }

    def _handle_self_update(
        self,
        ticket: Dict[str, Any],
        progress: Callable[[str, str, Optional[int]], None],
    ) -> Dict[str, Any]:
        progress("verifying", "Verifying companion update ticket", 5)
        try:
            payload = verify_ticket(
                ticket,
                self.signing_keys,
                expected_kind="companion_update",
                expected_platform=self.platform_id or "",
                allowed_owners=self.allowed_owners,
                r2_public_host=self.r2_public_host,
                used_jtis=self.state.used_jtis,
            )
        except TicketError as exc:
            return make_error_response(exc.code, exc.message)

        new_version = payload["version"]
        if compare_versions(new_version, __version__) <= 0:
            return make_error_response(
                "DOWNGRADE_BLOCKED",
                f"Companion update version {new_version} is not newer than {__version__}",
            )

        progress("consent", "Waiting for native confirmation", 10)
        denied = self._require_consent(
            action="update",
            item_name="ExtManager Companion",
            item_type="companion",
            version=new_version,
            source=payload["url"],
            sha256=payload["sha256"],
        )
        if denied is not None:
            return denied

        staging_parent = os.path.join(self.state.managed_root, "staging")
        os.makedirs(staging_parent, mode=0o700, exist_ok=True)
        staging_dir = tempfile.mkdtemp(prefix="companion-update-", dir=staging_parent)
        os.chmod(staging_dir, 0o700)
        staged_path = os.path.join(staging_dir, f"update-{uuid.uuid4().hex[:8]}.bin")
        try:
            try:
                download_and_verify(
                    payload["url"],
                    staged_path,
                    expected_sha256=payload["sha256"],
                    max_size_bytes=payload.get("size_bytes"),
                    allowed_owners=self.allowed_owners,
                    r2_public_host=self.r2_public_host,
                    progress_cb=lambda stage, msg, pct: progress(stage, msg, pct),
                )
            except DownloadError as exc:
                return make_error_response(exc.code, exc.message)

            progress("installing", "Applying companion update with elevation", 85)
            res = self._elevate_policy_helper("self_update", ticket=ticket, staged_path=staged_path)
            if not res.get("ok"):
                return res
            self.state.record_jti(payload["jti"], payload["exp"])
            self.state.save()
            progress("finalizing", "Companion update complete", 100)
            return {
                "ok": True,
                "action": "self_update",
                "version": new_version,
                "changed": bool(res.get("changed", True)),
            }
        finally:
            shutil.rmtree(staging_dir, ignore_errors=True)

    def _elevate_policy_helper(
        self,
        op: str,
        *,
        ticket: Optional[Dict[str, Any]] = None,
        extension_id: Optional[str] = None,
        staged_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        if self.os_name == "linux":
            return self._run_linux_helper(op, ticket=ticket, extension_id=extension_id, staged_path=staged_path)
        return self._run_windows_helper(op, ticket=ticket, extension_id=extension_id, staged_path=staged_path)

    def _run_linux_helper(
        self,
        op: str,
        *,
        ticket: Optional[Dict[str, Any]] = None,
        extension_id: Optional[str] = None,
        staged_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not os.path.isfile(self.helper_path) or os.path.islink(self.helper_path):
            return make_error_response("ELEVATION_UNAVAILABLE", "Policy helper is not installed")

        # Dedicated root-owned wrapper /opt/extmanager/policy-helper runs python3 -I directly.
        if self.helper_path.endswith(".py"):
            base_cmd = [self.python_path, "-I", self.helper_path]
        else:
            base_cmd = [self.helper_path]

        stdin_data: Optional[str] = None
        if op == "execute":
            base_cmd.extend(["execute", "-"])
            stdin_data = json.dumps(ticket, separators=(",", ":"), ensure_ascii=False)
        elif op == "uninstall_revoked":
            assert extension_id is not None
            base_cmd.extend(["uninstall-revoked", extension_id])
        elif op == "self_update":
            assert staged_path is not None
            base_cmd.extend(["self-update", staged_path])
            stdin_data = json.dumps(ticket, separators=(",", ":"), ensure_ascii=False)
        elif op == "install_manager":
            base_cmd.append("install-manager")
        else:
            return make_error_response("INVALID_REQUEST", "Unsupported helper op")

        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        if is_root:
            cmd = base_cmd
        else:
            try:
                verify_linux_owned_by_root_not_writable(self.helper_path, expect_dir=False)
            except ConfigError as exc:
                self.logger.error("Helper integrity check failed: %s", exc)
                return make_error_response("ELEVATION_UNAVAILABLE", str(exc))
            if shutil.which("pkexec") is None:
                return make_error_response("ELEVATION_UNAVAILABLE", "pkexec is not available on this system")
            cmd = ["pkexec"] + base_cmd

        try:
            proc = subprocess.run(
                cmd,
                input=stdin_data,
                shell=False,
                capture_output=True,
                text=True,
                timeout=ELEVATION_TIMEOUT_SECONDS,
                check=False,
            )
        except FileNotFoundError:
            return make_error_response("ELEVATION_UNAVAILABLE", "pkexec or helper executable not found")
        except subprocess.TimeoutExpired:
            return make_error_response("ELEVATION_DENIED", "Elevation prompt timed out")
        except OSError as exc:
            self.logger.error("Failed to launch helper: %s", exc)
            return make_error_response("ELEVATION_UNAVAILABLE", "Failed to start elevation helper")

        if not is_root:
            if proc.returncode == 126:
                return make_error_response("ELEVATION_DENIED", "Elevation was denied or cancelled")
            if proc.returncode == 127:
                return make_error_response("ELEVATION_UNAVAILABLE", "pkexec or polkit agent unavailable")

        return _parse_linux_helper_output(proc.stdout, proc.returncode)

    def _run_windows_helper(
        self,
        op: str,
        *,
        ticket: Optional[Dict[str, Any]] = None,
        extension_id: Optional[str] = None,
        staged_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Launch elevated Windows helper and read status via EXIT CODE ONLY (no result file)."""
        if not os.path.isfile(self.helper_path) or os.path.islink(self.helper_path):
            return make_error_response("ELEVATION_UNAVAILABLE", "Policy helper is not installed")

        tmp_dir = tempfile.mkdtemp(prefix="extmgr-")
        try:
            req_path = os.path.join(tmp_dir, "request.json")
            if op == "execute":
                payload: Dict[str, Any] = {"op": "execute", "ticket": ticket}
            elif op == "uninstall_revoked":
                payload = {"op": "uninstall_revoked", "extensionId": extension_id}
            elif op == "self_update":
                payload = {"op": "self_update", "ticket": ticket, "stagedPath": staged_path}
            elif op == "install_manager":
                payload = {"op": "install_manager"}
            else:
                return make_error_response("INVALID_REQUEST", "Unsupported helper op")

            with open(req_path, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

            try:
                ps_script = (
                    "$ErrorActionPreference = 'Stop'\n"
                    f"$py = {_ps_quote(self.python_path)}\n"
                    f"$helper = {_ps_arg_quote(self.helper_path)}\n"
                    f"$req = {_ps_arg_quote(req_path)}\n"
                    "if (-not (Test-Path -LiteralPath $py)) { exit 127 }\n"
                    "try {\n"
                    "  $p = Start-Process -FilePath $py "
                    "-ArgumentList @('-I', $helper, $req) "
                    "-Verb RunAs -Wait -WindowStyle Hidden -PassThru\n"
                    "  exit $p.ExitCode\n"
                    "} catch {\n"
                    "  exit 126\n"
                    "}\n"
                )
            except ValueError as exc:
                return make_error_response("INTERNAL", str(exc))

            encoded = base64.b64encode(ps_script.encode("utf-16-le")).decode("ascii")
            cmd = [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded,
            ]

            try:
                proc = subprocess.run(
                    cmd,
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=ELEVATION_TIMEOUT_SECONDS,
                    check=False,
                )
            except FileNotFoundError:
                return make_error_response("ELEVATION_UNAVAILABLE", "powershell.exe not found")
            except subprocess.TimeoutExpired:
                return make_error_response("ELEVATION_DENIED", "UAC elevation prompt timed out")
            except OSError as exc:
                self.logger.error("Failed to launch Windows elevation: %s", exc)
                return make_error_response("ELEVATION_UNAVAILABLE", "Failed to start elevation helper")

            return _map_windows_exit_code(proc.returncode, op)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def handle_install_manager(
        self,
        *,
        allow_tty_consent: bool = False,
        consent_fn: Optional[Callable[..., bool]] = None,
    ) -> Dict[str, Any]:
        """Install the pre-pinned Manager Chrome Extension from root/admin-owned config.json."""
        if self._config_error:
            return make_error_response("INTERNAL", f"Invalid companion config: {self._config_error}")
        mgr_id = self.manager_extension_id
        mgr_url = self.manager_update_url
        if not mgr_id or not mgr_url:
            return make_error_response(
                "INVALID_REQUEST",
                "Companion is not configured with manager_extension_id and manager_update_url. Re-run the installer with --manager-update-url.",
            )
        if not is_valid_extension_id(mgr_id):
            return make_error_response("INVALID_EXTENSION_ID", "Invalid manager_extension_id in config.json")
        if not is_allowed_update_url(
            mgr_url,
            allowed_owners=self.allowed_owners,
            r2_public_host=self.r2_public_host,
        ):
            return make_error_response("INVALID_UPDATE_URL", "Invalid manager_update_url in config.json")

        item_name = f"ExtManager Extension ({mgr_id})"
        plat_label = self.platform_id or self.os_name
        if consent_fn is not None:
            approved = bool(
                consent_fn(
                    action="install",
                    item_name=item_name,
                    item_type="chrome_extension",
                    version="latest",
                    platform=plat_label,
                    source=mgr_url,
                    sha256=None,
                )
            )
        elif detect_consent_ui() != "none":
            try:
                approved = request_consent(
                    action="install",
                    item_name=item_name,
                    item_type="chrome_extension",
                    version="latest",
                    platform=plat_label,
                    source=mgr_url,
                    sha256=None,
                )
            except ConsentUnavailableError as exc:
                return make_error_response("CONSENT_UI_UNAVAILABLE", str(exc))
        elif allow_tty_consent and sys.stdin.isatty():
            sys.stderr.write(
                f"Allow ExtManager to install {item_name} from {mgr_url}? [y/N]: "
            )
            sys.stderr.flush()
            try:
                answer = sys.stdin.readline().strip().lower()
            except OSError:
                return make_error_response("CONSENT_DENIED", "Failed to read confirmation input")
            approved = answer in ("y", "yes")
        else:
            return make_error_response(
                "CONSENT_UI_UNAVAILABLE",
                "No native confirmation dialog is available in this session",
            )

        if not approved:
            return make_error_response("CONSENT_DENIED", "Manager extension install was cancelled")

        self.logger.info("Installing pinned manager extension id=%s", mgr_id)
        return self._elevate_policy_helper("install_manager")

    def run_loop(
        self,
        stdin: Optional[BinaryIO] = None,
        stdout: Optional[BinaryIO] = None,
    ) -> int:
        """Read length-prefixed JSON requests until EOF or fatal framing error."""
        if stdin is None or stdout is None:
            configure_stdio_binary()
        in_stream = stdin if stdin is not None else sys.stdin.buffer
        out_stream = stdout if stdout is not None else sys.stdout.buffer

        def _emit(msg: Dict[str, Any]) -> None:
            write_message(out_stream, msg)

        self.logger.info("Native host started (version=%s, platform=%s)", __version__, self.platform_id)
        while True:
            try:
                raw = read_message(in_stream)
            except ProtocolError as exc:
                self.logger.warning("Protocol error (fatal=%s): %s", exc.fatal, exc.message)
                try:
                    _emit(make_error_response(exc.code, exc.message))
                except OSError:
                    return 1
                if exc.fatal:
                    return 1
                continue

            if raw is None:
                self.logger.info("EOF received; exiting cleanly")
                return 0

            try:
                response = self.handle_request(raw, emit_progress=_emit)
            except Exception:  # pylint: disable=broad-except
                self.logger.exception("Unhandled error processing request")
                req_id = raw.get("reqId") if isinstance(raw.get("reqId"), str) else None
                response = make_error_response("INTERNAL", "Internal host error", req_id=req_id)

            try:
                _emit(response)
            except (OSError, ProtocolError) as exc:
                self.logger.error("Failed to write response: %s", exc)
                return 1


def parse_install_manager_uri(raw_uri: object) -> bool:
    """Strictly accept ONLY the fixed target extmanager://install-manager (optional trailing '/')."""
    if not isinstance(raw_uri, str):
        return False
    if any(ord(ch) <= 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in raw_uri):
        return False
    if any(ch in raw_uri for ch in ("?", "#", "@", "\\")):
        return False
    lowered = raw_uri.lower()
    return lowered in ("extmanager://install-manager", "extmanager://install-manager/")


_CHROME_ORIGIN_ARG_RE = re.compile(r"^chrome-extension://([a-p]{32})/?$")
_CHROME_PARENT_WINDOW_ARG_RE = re.compile(r"^--parent-window=[0-9]+$")


def is_chrome_native_messaging_argv(
    args: List[str],
    expected_extension_id: Optional[str] = None,
) -> bool:
    """Return True when argv matches Chrome's native messaging host invocation.

    Chrome passes ``chrome-extension://<id>/`` on all platforms and also
    ``--parent-window=<decimal hwnd>`` on Windows (0 when called from a service worker).
    An empty argv is accepted for direct stdio invocation/testing.
    """
    if not args:
        return True
    if len(args) > 2:
        return False
    origin_match = _CHROME_ORIGIN_ARG_RE.fullmatch(args[0])
    if origin_match is None:
        return False
    if expected_extension_id and origin_match.group(1) != expected_extension_id:
        return False
    if len(args) == 2 and _CHROME_PARENT_WINDOW_ARG_RE.fullmatch(args[1]) is None:
        return False
    return True


def _report_cli_result(res: Dict[str, Any], *, is_uri: bool) -> int:
    if res.get("ok"):
        changed = res.get("changed", False)
        msg = (
            f"ExtManager extension policy {'installed' if changed else 'already present'}. "
            "Open chrome://restart in Chrome once (to restart background processes) to see the extension."
        )
        if sys.stderr is not None:
            sys.stderr.write(msg + "\n")
        if is_uri:
            show_notice_dialog("ExtManager Companion", msg, is_error=False)
        return 0
    err_code = str(res.get("error") or "INTERNAL")
    message = str(res.get("message") or "Operation failed")
    if sys.stderr is not None:
        sys.stderr.write(f"Error ({err_code}): {message}\n")
    if is_uri and err_code != "CONSENT_DENIED":
        show_notice_dialog(
            "ExtManager Companion — Install Failed",
            f"{message}\n(Code: {err_code})",
            is_error=True,
        )
    return ERROR_TO_EXIT_CODE.get(err_code, 1)


def main(argv: Optional[List[str]] = None) -> int:
    """Entrypoint for the native messaging host process and standalone CLI/URI modes."""
    args = list(sys.argv[1:] if argv is None else argv)
    host = NativeHost()
    if args == ["--install-manager"]:
        res = host.handle_install_manager(allow_tty_consent=True)
        return _report_cli_result(res, is_uri=False)

    if len(args) == 2 and args[0] == "--handle-uri":
        if not parse_install_manager_uri(args[1]):
            host.logger.warning("Rejected unsupported or parameterized extmanager URI")
            if sys.stderr is not None:
                sys.stderr.write("Error (INVALID_REQUEST): Unsupported URI\n")
            show_notice_dialog(
                "ExtManager Companion",
                "Unsupported extmanager:// link was rejected.",
                is_error=True,
            )
            return ERROR_TO_EXIT_CODE["INVALID_REQUEST"]
        res = host.handle_install_manager(allow_tty_consent=False)
        return _report_cli_result(res, is_uri=True)

    if is_chrome_native_messaging_argv(args, expected_extension_id=host.manager_extension_id):
        return host.run_loop()

    if sys.stderr is not None:
        sys.stderr.write("Error (INVALID_REQUEST): Unsupported command-line arguments\n")
    return ERROR_TO_EXIT_CODE["INVALID_REQUEST"]
