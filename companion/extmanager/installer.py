"""Utility app install strategies, shortcuts, CLI shims, launch, open_folder, and uninstall."""

from __future__ import annotations

import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from . import __version__
from .config import ConfigError
from .downloader import DownloadError, ProgressCallback, download_and_verify
from .extractor import ArchiveUnsafeError, extract_archive
from .state import StateStore, get_cli_bin_dir, get_shortcuts_dir
from .validation import (
    compare_versions,
    is_safe_cli_shim_name,
    is_safe_filename,
    is_safe_launch_arg,
    is_safe_relative_path,
    is_valid_deb_package_name,
    is_valid_package_id,
    is_valid_pm_version,
    is_valid_utility_app_id,
)

# Windows creationflags for detached process launch
_DETACHED_PROCESS = 0x00000008
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_SW_SHOWNORMAL = 1
_SEE_MASK_NOCLOSEPROCESS = 0x00000040
_INFINITE = 0xFFFFFFFF


class InstallError(Exception):
    """Raised when an app install, update, uninstall, launch, or open_folder fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _is_within(child_path: str, parent_dir: str) -> bool:
    """Return True if realpath(child_path) is strictly inside realpath(parent_dir)."""
    real_parent = os.path.realpath(parent_dir)
    real_child = os.path.realpath(child_path)
    try:
        common = os.path.commonpath([real_parent, real_child])
    except ValueError:
        return False
    return common == real_parent and real_child != real_parent


def _is_within_or_equal(child_path: str, parent_dir: str) -> bool:
    real_parent = os.path.realpath(parent_dir)
    real_child = os.path.realpath(child_path)
    try:
        return os.path.commonpath([real_parent, real_child]) == real_parent
    except ValueError:
        return False


def _sanitize_desktop_text(value: str, max_len: int = 160) -> str:
    """Strip newlines, NUL, and control chars to prevent Desktop Entry key injection."""
    cleaned = "".join(
        ch if (ord(ch) >= 0x20 and not (0x7F <= ord(ch) <= 0x9F)) else " "
        for ch in str(value)
    )
    return " ".join(cleaned.split())[:max_len]


def _escape_desktop_exec_arg(arg: str) -> str:
    """Quote and escape an argument per the XDG Desktop Entry Exec specification."""
    escaped = (
        arg.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("`", "\\`")
        .replace("$", "\\$")
        .replace("%", "%%")
    )
    return f'"{escaped}"'


def _normalize_origin(url: str) -> Optional[str]:
    try:
        p = urlsplit(url.strip())
    except ValueError:
        return None
    if p.scheme != "https" or not p.hostname:
        return None
    if p.path not in ("", "/") or p.query or p.fragment:
        return None
    if p.username is not None or p.password is not None or "@" in p.netloc:
        return None
    host = p.hostname.lower()
    if p.port in (None, 443):
        return f"https://{host}"
    return f"https://{host}:{p.port}"


def _write_zone_identifier_motw(file_path: str) -> None:
    """Attach Windows Mark-of-the-Web (ZoneId=3) ADS so SmartScreen evaluates installers."""
    if sys.platform != "win32":
        return
    ads_path = f"{file_path}:Zone.Identifier"
    try:
        with open(ads_path, "w", encoding="ascii") as fh:
            fh.write("[ZoneTransfer]\r\nZoneId=3\r\n")
    except OSError:
        # Non-NTFS filesystems may not support ADS; never crash install.
        pass


def _run_windows_exe_shellexec(exe_path: str) -> int:
    """Launch a Windows .exe installer via ShellExecuteExW so UAC manifests prompt properly."""
    from ctypes import wintypes  # pylint: disable=import-outside-toplevel

    class _SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("fMask", wintypes.ULONG),
            ("hwnd", wintypes.HWND),
            ("lpVerb", wintypes.LPCWSTR),
            ("lpFile", wintypes.LPCWSTR),
            ("lpParameters", wintypes.LPCWSTR),
            ("lpDirectory", wintypes.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wintypes.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wintypes.LPCWSTR),
            ("hkeyClass", wintypes.HKEY),
            ("dwHotKey", wintypes.DWORD),
            ("hIconOrMonitor", wintypes.HANDLE),
            ("hProcess", wintypes.HANDLE),
        ]

    info = _SHELLEXECUTEINFOW()
    info.cbSize = ctypes.sizeof(info)
    info.fMask = _SEE_MASK_NOCLOSEPROCESS
    info.lpVerb = "open"
    info.lpFile = exe_path
    info.lpDirectory = os.path.dirname(exe_path)
    info.nShow = _SW_SHOWNORMAL

    shell32 = ctypes.windll.shell32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        err = ctypes.get_last_error()
        if err == 1223:
            raise InstallError("ELEVATION_DENIED", "User cancelled installer elevation")
        raise InstallError("INSTALL_FAILED", "Failed to launch executable installer")

    if not info.hProcess:
        return 0
    try:
        kernel32.WaitForSingleObject(info.hProcess, _INFINITE)
        exit_code = wintypes.DWORD(0)
        kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(exit_code))
        return int(exit_code.value)
    finally:
        kernel32.CloseHandle(info.hProcess)


def _has_libfuse2() -> bool:
    """Detect whether FUSE 2 (libfuse.so.2) is available on Linux for AppImages."""
    if not sys.platform.startswith("linux"):
        return True
    try:
        if ctypes.util.find_library("fuse"):
            return True
    except Exception:  # pylint: disable=broad-except
        pass
    for candidate in (
        "/usr/lib/x86_64-linux-gnu/libfuse.so.2",
        "/usr/lib/aarch64-linux-gnu/libfuse.so.2",
        "/usr/lib64/libfuse.so.2",
        "/lib/x86_64-linux-gnu/libfuse.so.2",
    ):
        if os.path.exists(candidate):
            return True
    return False


def create_shortcut(
    *,
    item_id: str,
    name: str,
    entrypoint_abs: str,
    launch_args: Sequence[str],
    platform_name: str,
    shortcuts_dir: Optional[str] = None,
) -> Optional[str]:
    """Create a .desktop (Linux) or .lnk (Windows) shortcut without shell interpolation."""
    target_dir = shortcuts_dir if shortcuts_dir is not None else get_shortcuts_dir()
    os.makedirs(target_dir, mode=0o755, exist_ok=True)
    safe_name = _sanitize_desktop_text(name)

    if platform_name == "linux":
        desktop_path = os.path.join(target_dir, f"toolmgr-{item_id}.desktop")
        exec_parts = [_escape_desktop_exec_arg(entrypoint_abs)]
        exec_parts.extend(_escape_desktop_exec_arg(arg) for arg in launch_args)
        content = (
            "[Desktop Entry]\n"
            "Type=Application\n"
            "Version=1.0\n"
            f"Name={safe_name}\n"
            f"Exec={' '.join(exec_parts)}\n"
            "Terminal=false\n"
            "Categories=Utility;\n"
        )
        with open(desktop_path, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(desktop_path, 0o644)
        return desktop_path

    if platform_name == "windows":
        link_path = os.path.join(target_dir, f"{item_id}.lnk")
        tmp_dir = tempfile.mkdtemp(prefix="extmgr-lnk-")
        try:
            spec_path = os.path.join(tmp_dir, "shortcut.json")
            with open(spec_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "linkPath": link_path,
                        "targetPath": entrypoint_abs,
                        "arguments": " ".join(launch_args),
                        "workingDir": os.path.dirname(entrypoint_abs),
                        "description": safe_name,
                    },
                    fh,
                    ensure_ascii=False,
                )
            ps_spec = "'" + spec_path.replace("'", "''") + "'"
            script = (
                "$ErrorActionPreference = 'Stop'\n"
                f"$s = Get-Content -LiteralPath {ps_spec} -Raw -Encoding UTF8 | ConvertFrom-Json\n"
                "$ws = New-Object -ComObject WScript.Shell\n"
                "$lnk = $ws.CreateShortcut($s.linkPath)\n"
                "$lnk.TargetPath = $s.targetPath\n"
                "$lnk.Arguments = $s.arguments\n"
                "$lnk.WorkingDirectory = $s.workingDir\n"
                "$lnk.Description = $s.description\n"
                "$lnk.Save()\n"
            )
            encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
            proc = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-EncodedCommand",
                    encoded,
                ],
                shell=False,
                capture_output=True,
                timeout=30,
                check=False,
            )
            if proc.returncode != 0:
                return None
            return link_path
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    return None


def create_cli_shim(
    *,
    shim_name: str,
    entrypoint_abs: str,
    managed_root: str,
    platform_name: str,
    bin_dir: Optional[str] = None,
) -> Optional[str]:
    """Create a CLI shim without overwriting unrelated user binaries."""
    if not is_safe_cli_shim_name(shim_name):
        raise InstallError("INVALID_TICKET", "Unsafe cli_shim_name")
    target_bin = bin_dir if bin_dir is not None else get_cli_bin_dir(managed_root)
    os.makedirs(target_bin, mode=0o755, exist_ok=True)

    if platform_name == "linux":
        shim_path = os.path.join(target_bin, shim_name)
        if os.path.lexists(shim_path):
            if not os.path.islink(shim_path):
                raise InstallError("INSTALL_FAILED", f"Refusing to overwrite non-symlink CLI file: {shim_path}")
            existing_target = os.readlink(shim_path)
            resolved_existing = os.path.realpath(
                os.path.join(os.path.dirname(shim_path), existing_target)
                if not os.path.isabs(existing_target)
                else existing_target
            )
            if not _is_within_or_equal(resolved_existing, managed_root):
                raise InstallError("INSTALL_FAILED", f"Refusing to overwrite unmanaged symlink: {shim_path}")
            os.unlink(shim_path)
        os.symlink(entrypoint_abs, shim_path)
        return shim_path

    if platform_name == "windows":
        if any(ch in entrypoint_abs for ch in ('"', "%", "\r", "\n", "\x00")):
            raise InstallError("INSTALL_FAILED", "Entrypoint path contains unsupported .cmd characters")
        shim_path = os.path.join(target_bin, f"{shim_name}.cmd")
        if os.path.lexists(shim_path):
            try:
                with open(shim_path, "r", encoding="utf-8") as fh:
                    existing = fh.read(256)
                if "ToolManager" not in existing and managed_root not in existing:
                    raise InstallError("INSTALL_FAILED", f"Refusing to overwrite unmanaged shim: {shim_path}")
            except OSError as exc:
                raise InstallError("INSTALL_FAILED", "Cannot inspect existing CLI shim") from exc
        content = f"@echo off\r\nREM Managed by ToolManager\r\n\"{entrypoint_abs}\" %*\r\n"
        with open(shim_path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return shim_path

    return None


def _is_entry_in_dir(entry_path: str, parent_dir: str) -> bool:
    """Check if entry_path's parent directory resolves inside/equal to parent_dir (does not follow final symlink)."""
    entry_dir = os.path.dirname(os.path.abspath(entry_path))
    return _is_within_or_equal(entry_dir, parent_dir)


def _remove_recorded_artifacts(
    record: Dict[str, Any],
    *,
    managed_root: str,
    shortcuts_dir: Optional[str] = None,
    bin_dir: Optional[str] = None,
) -> None:
    allowed_shortcut_dir = shortcuts_dir if shortcuts_dir is not None else get_shortcuts_dir()
    allowed_bin_dir = bin_dir if bin_dir is not None else get_cli_bin_dir(managed_root)

    for sc_path in record.get("shortcuts", []):
        if isinstance(sc_path, str) and os.path.lexists(sc_path):
            if _is_entry_in_dir(sc_path, allowed_shortcut_dir):
                try:
                    os.unlink(sc_path)
                except OSError:
                    pass

    for shim_path in record.get("shims", []):
        if isinstance(shim_path, str) and os.path.lexists(shim_path):
            if _is_entry_in_dir(shim_path, allowed_bin_dir):
                try:
                    if os.path.islink(shim_path):
                        target = os.readlink(shim_path)
                        abs_target = (
                            os.path.join(os.path.dirname(shim_path), target)
                            if not os.path.isabs(target)
                            else target
                        )
                        if not _is_within_or_equal(abs_target, managed_root):
                            continue
                    os.unlink(shim_path)
                except OSError:
                    pass


def _safe_rmtree_managed(path: str, *, managed_root: str, item_id: str) -> None:
    item_root = os.path.join(managed_root, "apps", item_id)
    if not path or not os.path.exists(path):
        return
    if os.path.islink(path):
        return
    if not _is_within(path, item_root):
        raise InstallError("INSTALL_FAILED", "Refusing to delete directory outside managed root")
    shutil.rmtree(path, ignore_errors=False)


def _atomic_replace_dir(staged_dir: str, dest_dir: str) -> Optional[str]:
    """Replace dest_dir with staged_dir, returning backup_dir to clean up (if existed)."""
    os.makedirs(os.path.dirname(dest_dir), mode=0o700, exist_ok=True)
    backup_dir: Optional[str] = None
    if os.path.exists(dest_dir):
        backup_dir = f"{dest_dir}.bak.{uuid.uuid4().hex[:8]}"
        os.replace(dest_dir, backup_dir)
    try:
        os.replace(staged_dir, dest_dir)
    except OSError:
        if backup_dir is not None and os.path.exists(backup_dir):
            os.replace(backup_dir, dest_dir)
        raise
    return backup_dir


def check_anti_rollback(
    existing: Optional[Dict[str, Any]],
    new_version: str,
    *,
    allow_downgrade: bool,
) -> None:
    """Reject downgrading below installed version unless ticket explicitly allows it."""
    if existing is None:
        return
    old_ver = existing.get("version")
    if isinstance(old_ver, str) and old_ver:
        if compare_versions(new_version, old_ver) < 0 and not allow_downgrade:
            raise InstallError(
                "DOWNGRADE_BLOCKED",
                f"Refusing downgrade from {old_ver} to {new_version}",
            )


def build_package_manager_install_cmd(artifact: Dict[str, Any]) -> List[str]:
    """Build exact argv array for winget/flatpak/apt install (never --silent)."""
    pm_kind = artifact["pm_kind"]
    pkg_id = artifact["pm_package_id"]
    pm_ver = artifact.get("pm_version")
    if not is_valid_package_id(pm_kind, pkg_id):
        raise InstallError("INVALID_TICKET", "Invalid package manager ID")
    if pm_ver is not None and not is_valid_pm_version(pm_ver):
        raise InstallError("INVALID_TICKET", "Invalid package manager version")

    if pm_kind == "winget":
        cmd = ["winget", "install", "--id", pkg_id, "--exact"]
        if pm_ver:
            cmd.extend(["--version", pm_ver])
        cmd.extend(["--source", "winget", "--accept-package-agreements", "--accept-source-agreements"])
        return cmd
    if pm_kind == "flatpak":
        return ["flatpak", "install", "--user", "-y", "flathub", pkg_id]
    if pm_kind == "apt":
        spec = f"{pkg_id}={pm_ver}" if pm_ver else pkg_id
        return ["pkexec", "apt-get", "install", "-y", "--", spec]
    raise InstallError("INVALID_TICKET", f"Unsupported pm_kind: {pm_kind}")


def build_package_manager_uninstall_cmd(pm_kind: str, pkg_id: str) -> List[str]:
    """Build exact argv array for winget/flatpak/apt uninstall."""
    if not is_valid_package_id(pm_kind, pkg_id):
        raise InstallError("INVALID_TICKET", "Invalid package manager ID")
    if pm_kind == "winget":
        return ["winget", "uninstall", "--id", pkg_id, "--exact"]
    if pm_kind == "flatpak":
        return ["flatpak", "uninstall", "--user", "-y", pkg_id]
    if pm_kind == "apt":
        return ["pkexec", "apt-get", "remove", "-y", "--", pkg_id]
    raise InstallError("INVALID_TICKET", f"Unsupported pm_kind: {pm_kind}")


def verify_deb_package_name(deb_path: str, expected_pkg: str) -> None:
    """Verify .deb control Package field equals signed descriptor before invoking apt-get."""
    if not is_valid_deb_package_name(expected_pkg):
        raise InstallError("INVALID_TICKET", "Invalid expected deb package name")
    try:
        proc = subprocess.run(
            ["dpkg-deb", "-f", deb_path, "Package"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
        raise InstallError("INSTALL_FAILED", "dpkg-deb is unavailable to verify .deb package") from exc
    if proc.returncode != 0:
        raise InstallError("INSTALL_FAILED", "Failed to read .deb package metadata")
    actual = (proc.stdout or "").strip()
    if actual != expected_pkg:
        raise InstallError(
            "INSTALL_FAILED",
            f".deb package name mismatch (expected {expected_pkg}, got {actual})",
        )


def install_utility_app(
    payload: Dict[str, Any],
    *,
    state: StateStore,
    platform_name: str,
    allowed_owners: Optional[Sequence[str]] = None,
    r2_public_host: Optional[str] = None,
    progress_cb: Optional[ProgressCallback] = None,
    download_fn: Callable[..., Tuple[str, int]] = download_and_verify,
    run_cmd: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    shortcuts_dir: Optional[str] = None,
    bin_dir: Optional[str] = None,
    exe_launcher: Optional[Callable[[str], int]] = None,
) -> Dict[str, Any]:
    """Execute install or update of a utility_app from a verified ticket payload."""
    item = payload["item"]
    item_id = item["id"]
    item_name = item["name"]
    artifact = payload["artifact"]
    strategy = artifact["strategy"]
    version = artifact["version"]
    allow_downgrade = bool(payload.get("allow_downgrade", False))

    existing = state.get_app(item_id)
    check_anti_rollback(existing, version, allow_downgrade=allow_downgrade)

    now_ts = int(time.time())
    managed_root = state.managed_root
    staging_parent = os.path.join(managed_root, "staging")
    os.makedirs(staging_parent, mode=0o700, exist_ok=True)
    staging_dir = tempfile.mkdtemp(prefix=f"{item_id}-", dir=staging_parent)
    os.chmod(staging_dir, 0o700)

    final_install_dir = os.path.join(managed_root, "apps", item_id, version)
    entrypoint_rel: Optional[str] = None
    actual_sha256: Optional[str] = artifact.get("sha256")
    launch_args = list(artifact.get("launch_args", []))
    shortcuts: List[str] = []
    shims: List[str] = []
    backup_dir: Optional[str] = None

    try:
        if strategy == "portable_archive":
            archive_fmt = artifact["archive_format"]
            ext = ".zip" if archive_fmt == "zip" else ".tar.gz"
            archive_path = os.path.join(staging_dir, f"payload{ext}")
            try:
                actual_sha256, _ = download_fn(
                    artifact["url"],
                    archive_path,
                    expected_sha256=artifact["sha256"],
                    max_size_bytes=artifact.get("size_bytes"),
                    allowed_owners=allowed_owners,
                    r2_public_host=r2_public_host,
                    progress_cb=progress_cb,
                )
            except DownloadError as exc:
                raise InstallError(exc.code, exc.message) from exc

            if progress_cb is not None:
                progress_cb("installing", "Extracting archive safely", 50)
            extracted_dir = os.path.join(staging_dir, "extracted")
            try:
                extract_archive(archive_path, extracted_dir, archive_fmt)
            except ArchiveUnsafeError as exc:
                raise InstallError(exc.code, exc.message) from exc

            entrypoint_rel = artifact["entrypoint"]
            if not is_safe_relative_path(entrypoint_rel):
                raise InstallError("INVALID_TICKET", "Unsafe entrypoint path")
            entry_staged = os.path.join(extracted_dir, *entrypoint_rel.split("/"))
            if not _is_within(entry_staged, extracted_dir) or not os.path.isfile(entry_staged) or os.path.islink(entry_staged):
                raise InstallError("INSTALL_FAILED", "Archive entrypoint not found or not a regular file")

            backup_dir = _atomic_replace_dir(extracted_dir, final_install_dir)

        elif strategy == "single_binary":
            filename = artifact.get("filename")
            if filename is None:
                filename = artifact.get("entrypoint")
            if not is_safe_filename(filename):
                raise InstallError("INVALID_TICKET", "Unsafe or missing filename")
            app_staged = os.path.join(staging_dir, "app")
            os.makedirs(app_staged, mode=0o755, exist_ok=True)
            bin_path = os.path.join(app_staged, filename)
            try:
                actual_sha256, _ = download_fn(
                    artifact["url"],
                    bin_path,
                    expected_sha256=artifact["sha256"],
                    max_size_bytes=artifact.get("size_bytes"),
                    allowed_owners=allowed_owners,
                    r2_public_host=r2_public_host,
                    progress_cb=progress_cb,
                )
            except DownloadError as exc:
                raise InstallError(exc.code, exc.message) from exc

            if platform_name == "linux":
                os.chmod(bin_path, 0o755)
            entrypoint_rel = filename
            backup_dir = _atomic_replace_dir(app_staged, final_install_dir)

        elif strategy == "installer":
            filename = artifact["filename"]
            if not is_safe_filename(filename):
                raise InstallError("INVALID_TICKET", "Unsafe installer filename")
            dl_path = os.path.join(staging_dir, filename)
            try:
                actual_sha256, _ = download_fn(
                    artifact["url"],
                    dl_path,
                    expected_sha256=artifact["sha256"],
                    max_size_bytes=artifact.get("size_bytes"),
                    allowed_owners=allowed_owners,
                    r2_public_host=r2_public_host,
                    progress_cb=progress_cb,
                )
            except DownloadError as exc:
                raise InstallError(exc.code, exc.message) from exc

            if progress_cb is not None:
                progress_cb("installing", "Launching interactive installer", 75)
            inst_kind = artifact["installer_kind"]
            if platform_name == "windows":
                _write_zone_identifier_motw(dl_path)
                if inst_kind == "msi":
                    proc = run_cmd(["msiexec.exe", "/i", dl_path], shell=False, check=False)
                    rc = int(proc.returncode)
                elif inst_kind == "exe":
                    launcher = exe_launcher if exe_launcher is not None else _run_windows_exe_shellexec
                    rc = int(launcher(dl_path))
                else:
                    raise InstallError("UNSUPPORTED_PLATFORM", f"Unsupported Windows installer: {inst_kind}")
            elif platform_name == "linux":
                if inst_kind != "deb":
                    raise InstallError("UNSUPPORTED_PLATFORM", f"Unsupported Linux installer: {inst_kind}")
                verify_deb_package_name(dl_path, artifact["deb_package"])
                proc = run_cmd(["pkexec", "apt-get", "install", "-y", "--", dl_path], shell=False, check=False)
                rc = int(proc.returncode)
            else:
                raise InstallError("UNSUPPORTED_PLATFORM", f"Unsupported platform: {platform_name}")

            if rc == 126:
                raise InstallError("ELEVATION_DENIED", "Elevation was denied or cancelled")
            if rc != 0:
                raise InstallError("INSTALL_FAILED", f"Installer exited with code {rc}")
            os.makedirs(final_install_dir, mode=0o755, exist_ok=True)

        elif strategy == "package_manager":
            if progress_cb is not None:
                progress_cb("installing", f"Installing via {artifact['pm_kind']}", 50)
            cmd = build_package_manager_install_cmd(artifact)
            try:
                proc = run_cmd(cmd, shell=False, check=False)
            except FileNotFoundError as exc:
                raise InstallError("INSTALL_FAILED", f"Package manager {artifact['pm_kind']} not found") from exc
            if proc.returncode == 126:
                raise InstallError("ELEVATION_DENIED", "Elevation was denied or cancelled")
            if proc.returncode != 0:
                raise InstallError("INSTALL_FAILED", f"Package manager exited with code {proc.returncode}")
            os.makedirs(final_install_dir, mode=0o755, exist_ok=True)
            actual_sha256 = None

        else:
            raise InstallError("INVALID_TICKET", f"Unsupported strategy: {strategy}")

        # Create optional shortcut & CLI shim for strategies with a managed entrypoint.
        if entrypoint_rel is not None:
            entry_abs = os.path.join(final_install_dir, *entrypoint_rel.split("/"))
            if artifact.get("create_shortcut"):
                sc = create_shortcut(
                    item_id=item_id,
                    name=item_name,
                    entrypoint_abs=entry_abs,
                    launch_args=launch_args,
                    platform_name=platform_name,
                    shortcuts_dir=shortcuts_dir,
                )
                if sc:
                    shortcuts.append(sc)
            shim_name = artifact.get("cli_shim_name")
            if shim_name:
                shim_path = create_cli_shim(
                    shim_name=shim_name,
                    entrypoint_abs=entry_abs,
                    managed_root=managed_root,
                    platform_name=platform_name,
                    bin_dir=bin_dir,
                )
                if shim_path:
                    shims.append(shim_path)

        record: Dict[str, Any] = {
            "id": item_id,
            "name": item_name,
            "version": version,
            "platform": payload["platform"],
            "strategy": strategy,
            "installPath": final_install_dir,
            "entrypoint": entrypoint_rel,
            "launchArgs": launch_args,
            "sha256": actual_sha256,
            "shortcuts": shortcuts,
            "shims": shims,
            "pmKind": artifact.get("pm_kind"),
            "pmPackageId": artifact.get("pm_package_id"),
            "installerKind": artifact.get("installer_kind"),
            "debPackage": artifact.get("deb_package"),
            "installedAt": int(existing["installedAt"]) if existing and existing.get("installedAt") else now_ts,
            "updatedAt": now_ts,
        }

        if progress_cb is not None:
            progress_cb("finalizing", "Recording installed application state", 99)
        state.set_app(record)
        state.save()

        # Remove old version directory & old backup ONLY after state update succeeds.
        if backup_dir is not None and os.path.exists(backup_dir):
            shutil.rmtree(backup_dir, ignore_errors=True)
            backup_dir = None
        if existing is not None:
            old_path = existing.get("installPath")
            if isinstance(old_path, str) and old_path and os.path.realpath(old_path) != os.path.realpath(final_install_dir):
                try:
                    _safe_rmtree_managed(old_path, managed_root=managed_root, item_id=item_id)
                except (InstallError, OSError):
                    pass
            # Clean up any old shortcuts/shims no longer in the new record.
            old_only = {
                "shortcuts": [s for s in existing.get("shortcuts", []) if s not in shortcuts],
                "shims": [s for s in existing.get("shims", []) if s not in shims],
            }
            _remove_recorded_artifacts(
                old_only,
                managed_root=managed_root,
                shortcuts_dir=shortcuts_dir,
                bin_dir=bin_dir,
            )

        return record
    except Exception:
        if backup_dir is not None and os.path.exists(backup_dir) and not os.path.exists(final_install_dir):
            try:
                os.replace(backup_dir, final_install_dir)
            except OSError:
                pass
        raise
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)


def uninstall_utility_app(
    item_id: str,
    *,
    state: StateStore,
    run_cmd: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    shortcuts_dir: Optional[str] = None,
    bin_dir: Optional[str] = None,
) -> bool:
    """Remove a managed utility app's shortcuts, shims, package, and install directory."""
    if not is_valid_utility_app_id(item_id):
        raise InstallError("INVALID_REQUEST", "Invalid utility app id")
    record = state.get_app(item_id)
    if record is None:
        return False

    _remove_recorded_artifacts(
        record,
        managed_root=state.managed_root,
        shortcuts_dir=shortcuts_dir,
        bin_dir=bin_dir,
    )

    strategy = record.get("strategy")
    if strategy == "package_manager":
        pm_kind = record.get("pmKind")
        pkg_id = record.get("pmPackageId")
        if pm_kind and pkg_id:
            cmd = build_package_manager_uninstall_cmd(pm_kind, pkg_id)
            try:
                proc = run_cmd(cmd, shell=False, check=False)
                if proc.returncode == 126:
                    raise InstallError("ELEVATION_DENIED", "Elevation was denied or cancelled")
                if proc.returncode != 0:
                    raise InstallError("INSTALL_FAILED", f"Package uninstall failed (exit {proc.returncode})")
            except FileNotFoundError as exc:
                raise InstallError("INSTALL_FAILED", f"Package manager {pm_kind} not found") from exc
    elif strategy == "installer" and record.get("installerKind") == "deb" and record.get("debPackage"):
        deb_pkg = record["debPackage"]
        if is_valid_deb_package_name(deb_pkg):
            proc = run_cmd(["pkexec", "apt-get", "remove", "-y", "--", deb_pkg], shell=False, check=False)
            if proc.returncode == 126:
                raise InstallError("ELEVATION_DENIED", "Elevation was denied or cancelled")
            if proc.returncode != 0:
                raise InstallError("INSTALL_FAILED", f"apt-get remove failed (exit {proc.returncode})")

    install_path = record.get("installPath")
    if isinstance(install_path, str) and install_path:
        try:
            _safe_rmtree_managed(install_path, managed_root=state.managed_root, item_id=item_id)
        except OSError as exc:
            raise InstallError("INSTALL_FAILED", "Failed to remove application directory") from exc

    item_parent = os.path.join(state.managed_root, "apps", item_id)
    if os.path.isdir(item_parent):
        try:
            if not os.listdir(item_parent):
                os.rmdir(item_parent)
        except OSError:
            pass

    state.remove_app(item_id)
    state.save()
    return True


def launch_app(
    item_id: str,
    *,
    state: StateStore,
    platform_name: str,
    api_base_url: Optional[str] = None,
    tool_token: Optional[str] = None,
    configured_api_base_url: Optional[str] = None,
    popen_fn: Optional[Callable[..., Any]] = None,
) -> Optional[int]:
    """Launch a managed utility app detached, optionally injecting a validated tool token."""
    if not is_valid_utility_app_id(item_id):
        raise InstallError("INVALID_REQUEST", "Invalid utility app id")
    record = state.get_app(item_id)
    if record is None:
        raise InstallError("NOT_INSTALLED", "Application is not installed")

    install_path = record.get("installPath")
    entrypoint_rel = record.get("entrypoint")
    if not isinstance(install_path, str) or not isinstance(entrypoint_rel, str):
        raise InstallError("LAUNCH_FAILED", "Application does not have a launchable entrypoint")
    if not is_safe_relative_path(entrypoint_rel):
        raise InstallError("LAUNCH_FAILED", "Recorded entrypoint path is invalid")
    if not _is_within(install_path, os.path.join(state.managed_root, "apps")):
        raise InstallError("LAUNCH_FAILED", "Install path is outside managed directory")

    entry_abs = os.path.join(install_path, *entrypoint_rel.split("/"))
    if not _is_within(entry_abs, install_path):
        raise InstallError("LAUNCH_FAILED", "Entrypoint escapes install directory")
    try:
        st = os.lstat(entry_abs)
    except OSError as exc:
        raise InstallError("LAUNCH_FAILED", "Entrypoint file does not exist") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise InstallError("LAUNCH_FAILED", "Entrypoint is not a regular file")

    launch_args = record.get("launchArgs", [])
    if not isinstance(launch_args, list) or not all(is_safe_launch_arg(a) for a in launch_args):
        raise InstallError("LAUNCH_FAILED", "Recorded launch arguments failed validation")

    env = dict(os.environ)
    if platform_name == "linux" and entry_abs.lower().endswith(".appimage") and not _has_libfuse2():
        # Never pass --no-sandbox; extract-and-run avoids FUSE 2 dependency safely.
        env["APPIMAGE_EXTRACT_AND_RUN"] = "1"

    if tool_token is not None:
        if not configured_api_base_url or not api_base_url:
            raise InstallError("INVALID_REQUEST", "apiBaseUrl must match configured server origin")
        norm_req = _normalize_origin(api_base_url)
        norm_cfg = _normalize_origin(configured_api_base_url)
        if norm_req is None or norm_cfg is None or norm_req != norm_cfg:
            raise InstallError("INVALID_REQUEST", "apiBaseUrl does not match configured origin")
        env["TOOLMGR_API"] = norm_cfg
        env["TOOLMGR_TOKEN"] = tool_token

    cmd = [entry_abs] + list(launch_args)
    popen_kwargs: Dict[str, Any] = {
        "cwd": os.path.dirname(entry_abs),
        "env": env,
        "shell": False,
        "close_fds": True,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if platform_name == "windows":
        popen_kwargs["creationflags"] = _DETACHED_PROCESS | _CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True

    spawner = popen_fn if popen_fn is not None else subprocess.Popen
    try:
        proc = spawner(cmd, **popen_kwargs)
    except OSError as exc:
        raise InstallError("LAUNCH_FAILED", f"Failed to start application: {exc}") from exc
    return int(proc.pid) if getattr(proc, "pid", None) is not None else None


def open_app_folder(
    item_id: str,
    *,
    state: StateStore,
    platform_name: str,
    popen_fn: Optional[Callable[..., Any]] = None,
) -> None:
    """Open the managed install directory in the OS file manager."""
    if not is_valid_utility_app_id(item_id):
        raise InstallError("INVALID_REQUEST", "Invalid utility app id")
    record = state.get_app(item_id)
    if record is None:
        raise InstallError("NOT_INSTALLED", "Application is not installed")
    install_path = record.get("installPath")
    if not isinstance(install_path, str) or not os.path.isdir(install_path):
        raise InstallError("NOT_INSTALLED", "Application directory not found")
    if not _is_within(install_path, os.path.join(state.managed_root, "apps")):
        raise InstallError("LAUNCH_FAILED", "Install path is outside managed directory")

    opener_cmd = ["explorer.exe", install_path] if platform_name == "windows" else ["xdg-open", install_path]
    spawner = popen_fn if popen_fn is not None else subprocess.Popen
    try:
        spawner(
            opener_cmd,
            shell=False,
            close_fds=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise InstallError("LAUNCH_FAILED", f"Failed to open folder: {exc}") from exc


def verify_staged_file_sha256(file_path: str, expected_sha256: str) -> str:
    """Stream-hash a staged file (rejecting symlinks) and verify digest in constant time."""
    st = os.lstat(file_path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise InstallError("HASH_MISMATCH", "Staged update file must be a regular non-symlink file")
    hasher = hashlib.sha256()
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.read(64 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    actual = hasher.hexdigest().lower()
    if not hmac.compare_digest(actual, expected_sha256):
        raise InstallError("HASH_MISMATCH", "Staged companion update SHA-256 mismatch")
    return actual


def apply_companion_update_archive(
    staged_path: str,
    target_install_dir: str,
    *,
    expected_sha256: str,
    new_version: str,
    current_version: str = __version__,
) -> bool:
    """Copy staged archive into privileged temp dir while verifying SHA-256, then extract."""
    if compare_versions(new_version, current_version) <= 0:
        raise InstallError("DOWNGRADE_BLOCKED", "Companion update version must be strictly newer")

    tmp_root = tempfile.mkdtemp(prefix=".selfupdate-", dir=target_install_dir)
    try:
        # Copy out of any user-writable location with O_NOFOLLOW before hashing/extracting (prevents TOCTOU).
        st = os.lstat(staged_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise InstallError("HASH_MISMATCH", "Staged update file must be a regular non-symlink file")
        private_archive = os.path.join(tmp_root, "verified.archive")
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        hasher = hashlib.sha256()
        total_copied = 0
        max_bytes = 256 * 1024 * 1024  # 256 MiB cap for companion updates
        fd = os.open(staged_path, flags)
        with os.fdopen(fd, "rb") as src, open(private_archive, "wb") as dst:
            while True:
                chunk = src.read(64 * 1024)
                if not chunk:
                    break
                total_copied += len(chunk)
                if total_copied > max_bytes:
                    raise InstallError("ARCHIVE_UNSAFE", "Companion update archive exceeds size limit")
                hasher.update(chunk)
                dst.write(chunk)
        actual = hasher.hexdigest().lower()
        if not hmac.compare_digest(actual, expected_sha256):
            raise InstallError("HASH_MISMATCH", "Staged companion update SHA-256 mismatch")

        with open(private_archive, "rb") as fh:
            magic = fh.read(4)
        if magic[:2] == b"\x1f\x8b":
            archive_fmt = "tar.gz"
        elif magic[:2] == b"PK":
            archive_fmt = "zip"
        else:
            raise InstallError("ARCHIVE_UNSAFE", "Companion update must be a .tar.gz or .zip archive")

        extract_dir = os.path.join(tmp_root, "unpacked")
        extract_archive(private_archive, extract_dir, archive_fmt)
        # Accept archive rooted at companion/ or directly containing extmanager/.
        src_root = extract_dir
        if not os.path.isdir(os.path.join(src_root, "extmanager")):
            nested = os.path.join(extract_dir, "companion")
            if os.path.isdir(os.path.join(nested, "extmanager")):
                src_root = nested
            else:
                raise InstallError("ARCHIVE_UNSAFE", "Update archive missing extmanager package")

        src_pkg = os.path.join(src_root, "extmanager")
        src_host = os.path.join(src_root, "ext_manager_host.py")
        if not os.path.isfile(src_host):
            raise InstallError("ARCHIVE_UNSAFE", "Update archive missing ext_manager_host.py")

        dest_pkg = os.path.join(target_install_dir, "extmanager")
        os.makedirs(dest_pkg, mode=0o755, exist_ok=True)
        for name in os.listdir(src_pkg):
            if not name.endswith(".py"):
                continue
            src_file = os.path.join(src_pkg, name)
            if os.path.isfile(src_file) and not os.path.islink(src_file):
                dst_file = os.path.join(dest_pkg, name)
                tmp_dst = dst_file + ".new"
                shutil.copyfile(src_file, tmp_dst)
                os.chmod(tmp_dst, 0o644)
                os.replace(tmp_dst, dst_file)

        dst_host = os.path.join(target_install_dir, "ext_manager_host.py")
        tmp_host = dst_host + ".new"
        shutil.copyfile(src_host, tmp_host)
        os.chmod(tmp_host, 0o755)
        os.replace(tmp_host, dst_host)
        return True
    except (ArchiveUnsafeError, ConfigError) as exc:
        raise InstallError("ARCHIVE_UNSAFE", str(exc)) from exc
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
