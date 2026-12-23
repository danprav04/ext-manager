#!/usr/bin/env python3
"""Post-install configurator invoked by Inno Setup with bundled python.exe -I.

Writes config.json, policy_helper.py, ext_manager_host.bat, and
com.extmanager.host.json strictly via JSON serialization (zero string interpolation).
"""

from __future__ import annotations

import argparse
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from extmanager import NATIVE_HOST_NAME  # noqa: E402
from extmanager.config import KEY_ID_RE, decode_pubkey_b64  # noqa: E402
from extmanager.validation import (  # noqa: E402
    is_allowed_update_url,
    is_valid_api_base_url,
    is_valid_extension_id,
    is_valid_r2_public_host,
)

_BATCH_FORBIDDEN = set('"\r\n\0%!&|^<>')


def _write_utf8_no_bom(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def main() -> int:
    parser = argparse.ArgumentParser(description="Configure ExtManager Companion on Windows")
    parser.add_argument("--install-dir", required=True)
    parser.add_argument("--python-exe", required=True)
    parser.add_argument("--extension-id", required=True)
    parser.add_argument("--manager-update-url", default="")
    parser.add_argument("--signing-pubkey", action="append", default=[])
    parser.add_argument("--github-owner", action="append", default=[])
    parser.add_argument("--r2-host", default="")
    parser.add_argument("--api-base-url", default="")
    args = parser.parse_args()

    install_dir = os.path.abspath(args.install_dir)
    python_exe = os.path.abspath(args.python_exe)
    host_py = os.path.join(install_dir, "ext_manager_host.py")
    host_bat = os.path.join(install_dir, "ext_manager_host.bat")
    helper_py = os.path.join(install_dir, "policy_helper.py")
    config_path = os.path.join(install_dir, "config.json")
    manifest_path = os.path.join(install_dir, f"{NATIVE_HOST_NAME}.json")

    if not is_valid_extension_id(args.extension_id):
        raise SystemExit(f"Invalid --extension-id: {args.extension_id}")
    if any(ch in python_exe for ch in _BATCH_FORBIDDEN) or any(ch in host_py for ch in _BATCH_FORBIDDEN):
        raise SystemExit("Install path contains unsupported batch metacharacters")

    owners = []
    for raw_owner in args.github_owner:
        owner = raw_owner.strip().lower()
        if owner and owner not in owners:
            owners.append(owner)

    signing_keys = {}
    for entry in args.signing_pubkey:
        if ":" not in entry:
            raise SystemExit(f"Invalid --signing-pubkey entry: {entry}")
        kid, b64 = entry.split(":", 1)
        if not KEY_ID_RE.fullmatch(kid):
            raise SystemExit(f"Invalid signing key id: {kid}")
        decode_pubkey_b64(b64)
        signing_keys[kid] = b64.strip()

    r2_host = args.r2_host.strip().lower() or None
    if r2_host and not is_valid_r2_public_host(r2_host):
        raise SystemExit(f"Invalid --r2-host: {r2_host}")

    api_base_url = args.api_base_url.strip().rstrip("/") or None
    if api_base_url and not is_valid_api_base_url(api_base_url):
        raise SystemExit(f"Invalid --api-base-url: {api_base_url}")

    manager_update_url = args.manager_update_url.strip() or None
    if manager_update_url and not is_allowed_update_url(
        manager_update_url,
        allowed_owners=owners,
        r2_public_host=r2_host,
    ):
        raise SystemExit(f"Invalid --manager-update-url: {manager_update_url}")

    helper_launcher = (
        '"""Admin-owned launcher for ExtManager privileged policy helper."""\r\n'
        "import os\r\n"
        "import sys\r\n"
        "\r\n"
        "_INSTALL_DIR = os.path.dirname(os.path.abspath(__file__))\r\n"
        "if _INSTALL_DIR not in sys.path:\r\n"
        "    sys.path.insert(0, _INSTALL_DIR)\r\n"
        "\r\n"
        "from extmanager.policy_helper import main  # noqa: E402\r\n"
        "\r\n"
        'if __name__ == "__main__":\r\n'
        "    sys.exit(main())\r\n"
    )
    _write_utf8_no_bom(helper_py, helper_launcher)

    cfg = {
        "allowed_github_owners": owners,
        "signing_keys": signing_keys,
        "r2_public_host": r2_host,
        "api_base_url": api_base_url,
        "browser": "chrome",
        "helper_path": helper_py,
        "manager_extension_id": args.extension_id,
        "manager_update_url": manager_update_url,
    }
    _write_utf8_no_bom(config_path, json.dumps(cfg, indent=2) + "\r\n")

    bat = f'@echo off\r\n"{python_exe}" -I "{host_py}" %*\r\n'
    _write_utf8_no_bom(host_bat, bat)

    manifest = {
        "name": NATIVE_HOST_NAME,
        "description": "ExtManager native messaging host for Chrome extension and utility app management",
        "path": host_bat,
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{args.extension_id}/"],
    }
    _write_utf8_no_bom(manifest_path, json.dumps(manifest, indent=2) + "\r\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
