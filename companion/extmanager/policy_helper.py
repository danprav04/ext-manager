"""Privileged policy helper executed via pkexec (Linux) or UAC RunAs (Windows).

Security properties (Phase 2):
- Re-verifies Ed25519 signed tickets itself against root/admin-owned config.json.
- On Windows, NEVER writes any result file into a user-writable temp dir; reports
  outcome strictly via process exit code (0=changed, 2=unchanged, 10..32=error code).
- Serializes writes with a cross-process FileLock and maintains a privileged used-JTI cache.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from typing import Any, Callable, Dict, List, Optional, Tuple

if __package__ in (None, ""):
    _parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _parent not in sys.path:
        sys.path.insert(0, _parent)

from extmanager.config import (  # noqa: E402
    ERROR_TO_EXIT_CODE,
    EXIT_OK_CHANGED,
    EXIT_OK_UNCHANGED,
    LINUX_INSTALL_DIR,
    ConfigError,
    get_default_config_path,
    get_default_helper_jtis_path,
    get_default_helper_lock_path,
    get_os_arch_platform,
    get_windows_install_dir,
    load_config,
    load_strict_json_file,
    parse_strict_json_text,
    verify_linux_owned_by_root_not_writable,
)
from extmanager.installer import InstallError, apply_companion_update_archive  # noqa: E402
from extmanager.policy_linux import PolicyError, apply_linux_policy  # noqa: E402
from extmanager.policy_windows import apply_windows_policy  # noqa: E402
from extmanager.protocol import MAX_MESSAGE_BYTES, ProtocolError, make_error_response  # noqa: E402
from extmanager.state import FileLock, LockBusyError, load_used_jtis, save_used_jtis  # noqa: E402
from extmanager.tickets import TicketError, verify_ticket  # noqa: E402
from extmanager.validation import is_allowed_update_url, is_valid_extension_id  # noqa: E402


def verify_helper_integrity(
    config_path: str,
    *,
    extra_files: Optional[List[str]] = None,
) -> None:
    """Verify helper code, parent directories, and config file are securely owned."""
    if sys.platform.startswith("linux"):
        verify_linux_owned_by_root_not_writable(config_path, expect_dir=False)
        config_dir = os.path.dirname(os.path.abspath(config_path))
        verify_linux_owned_by_root_not_writable(config_dir, expect_dir=True)

        checked = [os.path.abspath(__file__)]
        if extra_files:
            checked.extend(os.path.abspath(p) for p in extra_files)
        pkg_dir = os.path.dirname(os.path.abspath(__file__))
        verify_linux_owned_by_root_not_writable(pkg_dir, expect_dir=True)
        for name in os.listdir(pkg_dir):
            if name.endswith(".py"):
                checked.append(os.path.join(pkg_dir, name))
        for path in dict.fromkeys(checked):
            verify_linux_owned_by_root_not_writable(path, expect_dir=False)
            verify_linux_owned_by_root_not_writable(os.path.dirname(path), expect_dir=True)
    elif sys.platform == "win32":
        st = os.lstat(config_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ConfigError(f"Unsafe config file: {config_path}")
        if os.path.islink(os.path.abspath(__file__)):
            raise ConfigError("Refusing to run symlinked helper")


def _exit_code_for_ok(changed: bool) -> int:
    return EXIT_OK_CHANGED if changed else EXIT_OK_UNCHANGED


def _read_stdin_json(max_bytes: int = MAX_MESSAGE_BYTES) -> Dict[str, Any]:
    raw = sys.stdin.buffer.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ProtocolError("INVALID_REQUEST", "Helper stdin payload exceeds size limit")
    try:
        text = raw.decode("utf-8", errors="strict")
        return parse_strict_json_text(text, source="stdin")
    except (UnicodeDecodeError, ConfigError) as exc:
        raise ProtocolError("INVALID_REQUEST", f"Invalid stdin JSON: {exc}") from exc


def _parse_linux_argv(argv: List[str]) -> Dict[str, Any]:
    """Parse Linux helper CLI args.

    Supported forms:
      execute -                     (reads SignedTicketEnvelope JSON from stdin)
      uninstall-revoked <ext_id>    (removes existing managed extension entry only)
      self-update <staged_path>     (reads SignedTicketEnvelope JSON from stdin)
      install-manager               (installs pre-pinned manager extension from config.json)
    """
    if not argv:
        raise ProtocolError("INVALID_REQUEST", "Missing helper arguments")
    cmd = argv[0]
    if cmd == "execute" and len(argv) == 2 and argv[1] == "-":
        return {"op": "execute", "ticket": _read_stdin_json()}
    if cmd == "uninstall-revoked" and len(argv) == 2:
        return {"op": "uninstall_revoked", "extensionId": argv[1]}
    if cmd == "self-update" and len(argv) == 2:
        return {"op": "self_update", "stagedPath": argv[1], "ticket": _read_stdin_json()}
    if cmd == "install-manager" and len(argv) == 1:
        return {"op": "install_manager"}
    raise ProtocolError("INVALID_REQUEST", "Unsupported helper command or arguments")


def _read_windows_request_file(req_path: str) -> Dict[str, Any]:
    """Read and strictly validate the Windows JSON request file (never writes back)."""
    if not req_path:
        raise ProtocolError("INVALID_REQUEST", "Missing request file path")
    abs_req = os.path.abspath(req_path)
    try:
        st = os.lstat(abs_req)
    except OSError as exc:
        raise ProtocolError("INVALID_REQUEST", "Cannot access request file") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ProtocolError("INVALID_REQUEST", "Request file must be a regular non-symlink file")
    try:
        raw = load_strict_json_file(abs_req, max_bytes=MAX_MESSAGE_BYTES)
    except ConfigError as exc:
        raise ProtocolError("INVALID_REQUEST", str(exc)) from exc

    op = raw.get("op")
    if op == "execute":
        if set(raw.keys()) != {"op", "ticket"} or not isinstance(raw.get("ticket"), dict):
            raise ProtocolError("INVALID_REQUEST", "Malformed execute request")
        return raw
    if op == "uninstall_revoked":
        if set(raw.keys()) != {"op", "extensionId"} or not isinstance(raw.get("extensionId"), str):
            raise ProtocolError("INVALID_REQUEST", "Malformed uninstall_revoked request")
        return raw
    if op == "self_update":
        if (
            set(raw.keys()) != {"op", "ticket", "stagedPath"}
            or not isinstance(raw.get("ticket"), dict)
            or not isinstance(raw.get("stagedPath"), str)
        ):
            raise ProtocolError("INVALID_REQUEST", "Malformed self_update request")
        return raw
    if op == "install_manager":
        if set(raw.keys()) != {"op"}:
            raise ProtocolError("INVALID_REQUEST", "Malformed install_manager request")
        return raw
    raise ProtocolError("INVALID_REQUEST", "Unsupported helper op")


def execute_helper_request(
    req: Dict[str, Any],
    cfg: Dict[str, Any],
    *,
    os_name: Optional[str] = None,
    platform_id: Optional[str] = None,
    now: Optional[int] = None,
    jtis_path: Optional[str] = None,
    lock_path: Optional[str] = None,
    install_dir: Optional[str] = None,
    apply_linux_fn: Optional[Callable[..., bool]] = None,
    apply_windows_fn: Optional[Callable[..., bool]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Re-verify ticket & inputs independently and apply the privileged action."""
    linux_apply = apply_linux_fn if apply_linux_fn is not None else apply_linux_policy
    windows_apply = apply_windows_fn if apply_windows_fn is not None else apply_windows_policy
    detected_os, _arch, detected_plat = get_os_arch_platform()
    plat_os = os_name if os_name is not None else detected_os
    plat_id = platform_id if platform_id is not None else detected_plat
    if plat_os not in ("linux", "windows") or not plat_id:
        return (
            ERROR_TO_EXIT_CODE["UNSUPPORTED_PLATFORM"],
            make_error_response("UNSUPPORTED_PLATFORM", f"Unsupported platform: {plat_os}"),
        )

    op = req.get("op")
    if op not in ("execute", "uninstall_revoked", "self_update", "install_manager"):
        return (
            ERROR_TO_EXIT_CODE["INVALID_REQUEST"],
            make_error_response("INVALID_REQUEST", "Unsupported helper operation"),
        )

    def _run_locked() -> Tuple[int, Dict[str, Any]]:
        if op == "install_manager":
            mgr_id = cfg.get("manager_extension_id")
            mgr_url = cfg.get("manager_update_url")
            if not mgr_id or not mgr_url:
                return (
                    ERROR_TO_EXIT_CODE["INVALID_REQUEST"],
                    make_error_response(
                        "INVALID_REQUEST",
                        "Manager extension install is not configured in config.json",
                    ),
                )
            if not is_valid_extension_id(mgr_id):
                return (
                    ERROR_TO_EXIT_CODE["INVALID_EXTENSION_ID"],
                    make_error_response(
                        "INVALID_EXTENSION_ID",
                        "Invalid manager_extension_id in config.json",
                    ),
                )
            if not is_allowed_update_url(
                mgr_url,
                allowed_owners=cfg.get("allowed_github_owners", []),
                r2_public_host=cfg.get("r2_public_host"),
            ):
                return (
                    ERROR_TO_EXIT_CODE["INVALID_UPDATE_URL"],
                    make_error_response(
                        "INVALID_UPDATE_URL",
                        "Invalid manager_update_url in config.json",
                    ),
                )
            try:
                if plat_os == "linux":
                    changed = linux_apply("install", mgr_id, mgr_url, policy_path=cfg["policy_path"])
                else:
                    changed = windows_apply("install", mgr_id, mgr_url)
            except (PolicyError, PermissionError) as exc:
                return (
                    ERROR_TO_EXIT_CODE["POLICY_WRITE_FAILED"],
                    make_error_response("POLICY_WRITE_FAILED", str(exc)),
                )
            return _exit_code_for_ok(changed), {
                "ok": True,
                "action": "install_manager",
                "extensionId": mgr_id,
                "changed": bool(changed),
            }

        if op == "uninstall_revoked":
            ext_id = req.get("extensionId")
            if not is_valid_extension_id(ext_id):
                return (
                    ERROR_TO_EXIT_CODE["INVALID_EXTENSION_ID"],
                    make_error_response("INVALID_EXTENSION_ID", "Invalid extension ID"),
                )
            try:
                if plat_os == "linux":
                    changed = linux_apply("uninstall", ext_id, None, policy_path=cfg["policy_path"])
                else:
                    changed = windows_apply("uninstall", ext_id, None)
            except (PolicyError, PermissionError) as exc:
                return (
                    ERROR_TO_EXIT_CODE["POLICY_WRITE_FAILED"],
                    make_error_response("POLICY_WRITE_FAILED", str(exc)),
                )
            return _exit_code_for_ok(changed), {
                "ok": True,
                "action": "uninstall_revoked",
                "extensionId": ext_id,
                "changed": bool(changed),
            }

        # Both 'execute' and 'self_update' REQUIRE a valid Ed25519 signed ticket!
        effective_jtis_path = jtis_path if jtis_path is not None else get_default_helper_jtis_path()
        try:
            used_jtis = load_used_jtis(effective_jtis_path, now=now) if effective_jtis_path else {}
        except ConfigError as exc:
            return (
                ERROR_TO_EXIT_CODE["INTERNAL"],
                make_error_response("INTERNAL", f"Failed to read replay cache: {exc}"),
            )

        expected_kind = "item" if op == "execute" else "companion_update"
        try:
            payload = verify_ticket(
                req["ticket"],
                cfg.get("signing_keys", {}),
                expected_kind=expected_kind,
                expected_platform=plat_id,
                allowed_owners=cfg.get("allowed_github_owners", []),
                r2_public_host=cfg.get("r2_public_host"),
                now=now,
                used_jtis=used_jtis,
            )
        except TicketError as exc:
            code = ERROR_TO_EXIT_CODE.get(exc.code, ERROR_TO_EXIT_CODE["INVALID_TICKET"])
            return code, make_error_response(exc.code, exc.message)

        if op == "execute":
            item = payload["item"]
            if item["type"] != "chrome_extension":
                return (
                    ERROR_TO_EXIT_CODE["INVALID_TICKET"],
                    make_error_response("INVALID_TICKET", "Helper only handles chrome_extension tickets"),
                )
            ext_id = item["id"]
            ticket_op = payload["op"]
            update_url: Optional[str] = None
            policy_action = "uninstall" if ticket_op == "uninstall" else "install"
            if policy_action == "install":
                update_url = payload["chrome"]["update_xml_url"]
            try:
                if plat_os == "linux":
                    changed = linux_apply(policy_action, ext_id, update_url, policy_path=cfg["policy_path"])
                else:
                    changed = windows_apply(policy_action, ext_id, update_url)
            except (PolicyError, PermissionError) as exc:
                return (
                    ERROR_TO_EXIT_CODE["POLICY_WRITE_FAILED"],
                    make_error_response("POLICY_WRITE_FAILED", str(exc)),
                )

            if effective_jtis_path:
                used_jtis[payload["jti"]] = payload["exp"]
                try:
                    save_used_jtis(effective_jtis_path, used_jtis, mode=0o600, now=now)
                except OSError:
                    pass

            return _exit_code_for_ok(changed), {
                "ok": True,
                "action": policy_action,
                "extensionId": ext_id,
                "changed": bool(changed),
            }

        # op == "self_update"
        staged_path = req["stagedPath"]
        target_dir = install_dir if install_dir is not None else (
            LINUX_INSTALL_DIR if plat_os == "linux" else get_windows_install_dir()
        )
        try:
            changed = apply_companion_update_archive(
                staged_path,
                target_dir,
                expected_sha256=payload["sha256"],
                new_version=payload["version"],
            )
        except InstallError as exc:
            code = ERROR_TO_EXIT_CODE.get(exc.code, ERROR_TO_EXIT_CODE["INSTALL_FAILED"])
            return code, make_error_response(exc.code, exc.message)

        if effective_jtis_path:
            used_jtis[payload["jti"]] = payload["exp"]
            try:
                save_used_jtis(effective_jtis_path, used_jtis, mode=0o600, now=now)
            except OSError:
                pass

        return _exit_code_for_ok(changed), {
            "ok": True,
            "action": "self_update",
            "version": payload["version"],
            "changed": bool(changed),
        }

    effective_lock = lock_path if lock_path is not None else get_default_helper_lock_path()
    try:
        with FileLock(effective_lock, blocking=True, timeout=5.0):
            return _run_locked()
    except LockBusyError:
        return ERROR_TO_EXIT_CODE["BUSY"], make_error_response("BUSY", "Policy helper is busy")
    except OSError:
        return (
            ERROR_TO_EXIT_CODE["POLICY_WRITE_FAILED"],
            make_error_response("POLICY_WRITE_FAILED", "Failed to acquire policy lock"),
        )


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for policy_helper.py.

    On Windows, exits with code only (NEVER writes to user-writable temp dirs).
    On Linux, also prints a single JSON result line to stdout for pkexec callers.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    os_name, _arch, plat_id = get_os_arch_platform()

    def _emit(code: int, resp: Dict[str, Any]) -> int:
        # Windows elevated helper MUST NOT write files to user-writable directories.
        if os_name == "linux":
            sys.stdout.write(json.dumps(resp, separators=(",", ":"), ensure_ascii=False) + "\n")
            sys.stdout.flush()
        return code

    if os_name not in ("linux", "windows") or not plat_id:
        return _emit(
            ERROR_TO_EXIT_CODE["UNSUPPORTED_PLATFORM"],
            make_error_response("UNSUPPORTED_PLATFORM", f"Unsupported platform: {os_name}"),
        )

    config_path = get_default_config_path()
    try:
        extra_files: List[str] = []
        if sys.argv and sys.argv[0] and os.path.exists(sys.argv[0]):
            extra_files.append(sys.argv[0])
        verify_helper_integrity(config_path, extra_files=extra_files)
        cfg = load_config(config_path, require_root_owned=(os_name == "linux"))
    except ConfigError as exc:
        return _emit(
            ERROR_TO_EXIT_CODE["INTERNAL"],
            make_error_response("INTERNAL", f"Helper security check failed: {exc}"),
        )

    try:
        if os_name == "windows":
            if len(args) != 1:
                raise ProtocolError("INVALID_REQUEST", "Expected single request file argument")
            req = _read_windows_request_file(args[0])
        else:
            req = _parse_linux_argv(args)
    except ProtocolError as exc:
        return _emit(
            ERROR_TO_EXIT_CODE["INVALID_REQUEST"],
            make_error_response(exc.code, exc.message),
        )

    code, resp = execute_helper_request(req, cfg, os_name=os_name, platform_id=plat_id)
    return _emit(code, resp)


if __name__ == "__main__":
    sys.exit(main())
