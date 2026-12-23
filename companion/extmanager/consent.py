"""Trusted outside-browser native OS confirmation dialog (consent UI)."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from typing import Optional, Tuple

_CONSENT_TIMEOUT_SECONDS = 180

# Win32 MessageBoxW flags
_MB_YESNO = 0x00000004
_MB_ICONQUESTION = 0x00000020
_MB_DEFBUTTON2 = 0x00000100
_MB_TOPMOST = 0x00040000
_IDYES = 6


class ConsentUnavailableError(Exception):
    """Raised when no native OS consent dialog mechanism is available."""


def _clean_line(text: str, max_len: int = 240) -> str:
    """Strip newlines and control characters to prevent dialog text spoofing."""
    cleaned = "".join(
        ch if (ord(ch) >= 0x20 and not (0x7F <= ord(ch) <= 0x9F)) else " "
        for ch in str(text)
    )
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_len]


def format_sha256(sha256: Optional[str]) -> str:
    """Format a 64-char SHA-256 hex digest into readable 8-char groups."""
    if not sha256:
        return "(none — managed by package manager)"
    s = _clean_line(sha256.lower(), 64)
    return " ".join(s[i : i + 8] for i in range(0, len(s), 8))


def detect_consent_ui() -> str:
    """Detect the available native consent UI backend without side effects."""
    if sys.platform == "win32":
        return "win32"
    if not sys.platform.startswith("linux"):
        return "none"
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return "none"
    if shutil.which("zenity") is not None:
        return "zenity"
    if shutil.which("kdialog") is not None:
        return "kdialog"
    try:
        if importlib.util.find_spec("tkinter") is not None:
            return "tkinter"
    except (ImportError, ValueError):
        pass
    return "none"


def build_consent_message(
    *,
    action: str,
    item_name: str,
    item_type: str,
    version: str,
    platform: str,
    source: str,
    sha256: Optional[str] = None,
) -> Tuple[str, str]:
    """Construct sanitized (title, body) text for the native confirmation prompt."""
    verb = _clean_line(action.capitalize(), 32)
    title = f"ExtManager — Confirm {verb}"
    lines = [
        f"Allow ExtManager to {verb.lower()} this item?",
        "",
        f"Item: {_clean_line(item_name, 160)}",
        f"Type: {_clean_line(item_type, 40)}",
        f"Version: {_clean_line(version, 64)}",
        f"Platform: {_clean_line(platform, 32)}",
        f"Source: {_clean_line(source, 240)}",
        f"SHA-256: {format_sha256(sha256)}",
    ]
    return title, "\n".join(lines)


def request_consent(
    *,
    action: str,
    item_name: str,
    item_type: str,
    version: str,
    platform: str,
    source: str,
    sha256: Optional[str] = None,
    backend: Optional[str] = None,
) -> bool:
    """Display an out-of-browser native consent prompt. Default choice is always Deny/No.

    Raises ConsentUnavailableError if no native UI backend is available (never auto-approves).
    """
    ui = backend if backend is not None else detect_consent_ui()
    if ui == "none":
        raise ConsentUnavailableError("No native confirmation dialog is available in this session")

    title, body = build_consent_message(
        action=action,
        item_name=item_name,
        item_type=item_type,
        version=version,
        platform=platform,
        source=source,
        sha256=sha256,
    )

    if ui == "win32":
        import ctypes  # pylint: disable=import-outside-toplevel

        flags = _MB_YESNO | _MB_ICONQUESTION | _MB_DEFBUTTON2 | _MB_TOPMOST
        result = ctypes.windll.user32.MessageBoxW(0, body, title, flags)  # type: ignore[attr-defined]
        return result == _IDYES

    if ui == "zenity":
        try:
            proc = subprocess.run(
                [
                    "zenity",
                    "--question",
                    "--no-markup",
                    "--title",
                    title,
                    "--text",
                    body,
                    "--ok-label",
                    "Allow",
                    "--cancel-label",
                    "Cancel",
                ],
                shell=False,
                capture_output=True,
                timeout=_CONSENT_TIMEOUT_SECONDS,
                check=False,
            )
            return proc.returncode == 0
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            return False

    if ui == "kdialog":
        try:
            proc = subprocess.run(
                ["kdialog", "--title", title, "--yesno", body],
                shell=False,
                capture_output=True,
                timeout=_CONSENT_TIMEOUT_SECONDS,
                check=False,
            )
            return proc.returncode == 0
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            return False

    if ui == "tkinter":
        try:
            import tkinter  # pylint: disable=import-outside-toplevel
            from tkinter import messagebox  # pylint: disable=import-outside-toplevel

            root = tkinter.Tk()
            try:
                root.withdraw()
                root.attributes("-topmost", True)
                return bool(messagebox.askyesno(title, body, default="no", parent=root))
            finally:
                root.destroy()
        except Exception:  # pylint: disable=broad-except
            raise ConsentUnavailableError("Failed to display tkinter consent dialog")

    raise ConsentUnavailableError(f"Unsupported consent UI backend: {ui}")


def show_notice_dialog(
    title: str,
    message: str,
    *,
    is_error: bool = False,
    backend: Optional[str] = None,
) -> bool:
    """Display a sanitized informational or error dialog if a native GUI backend exists.

    Never raises; returns True if a dialog was shown, False otherwise.
    """
    ui = backend if backend is not None else detect_consent_ui()
    if ui == "none":
        return False

    clean_title = _clean_line(title, 120)
    clean_body = "\n".join(_clean_line(line, 240) for line in str(message).splitlines()[:10])

    if ui == "win32":
        try:
            import ctypes  # pylint: disable=import-outside-toplevel

            icon = 0x00000010 if is_error else 0x00000040  # MB_ICONERROR / MB_ICONINFORMATION
            ctypes.windll.user32.MessageBoxW(0, clean_body, clean_title, icon | _MB_TOPMOST)  # type: ignore[attr-defined]
            return True
        except Exception:  # pylint: disable=broad-except
            return False

    if ui == "zenity":
        try:
            kind = "--error" if is_error else "--info"
            subprocess.run(
                ["zenity", kind, "--no-markup", "--title", clean_title, "--text", clean_body],
                shell=False,
                capture_output=True,
                timeout=60,
                check=False,
            )
            return True
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            return False

    if ui == "kdialog":
        try:
            kind = "--error" if is_error else "--msgbox"
            subprocess.run(
                ["kdialog", "--title", clean_title, kind, clean_body],
                shell=False,
                capture_output=True,
                timeout=60,
                check=False,
            )
            return True
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            return False

    return False
