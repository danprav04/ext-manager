#!/usr/bin/env bash
set -euo pipefail

# Builds a single-file Debian/Ubuntu package (.deb) for ExtManager Companion.
# Double-clicking the resulting .deb installs root-owned /opt/extmanager, the Polkit
# action, system-wide Chrome/Chromium Native Messaging manifests, and the fixed-target
# extmanager:// URI handler with zero terminal commands required.

VERSION=""
ARCH=""
EXTENSION_ID=""
MANAGER_UPDATE_URL=""
SIGNING_PUBKEY=""
API_BASE_URL=""
OUTPUT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --extension-id) EXTENSION_ID="$2"; shift 2 ;;
    --manager-update-url) MANAGER_UPDATE_URL="$2"; shift 2 ;;
    --signing-pubkey) SIGNING_PUBKEY="$2"; shift 2 ;;
    --api-base-url) API_BASE_URL="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; exit 1 ;;
  esac
done

[[ -n "$VERSION" && "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([~+-][0-9A-Za-z._-]+)?$ ]] || { echo "Invalid --version" >&2; exit 1; }
[[ "$ARCH" == "amd64" || "$ARCH" == "arm64" ]] || { echo "--arch must be amd64 or arm64" >&2; exit 1; }
[[ "$EXTENSION_ID" =~ ^[a-p]{32}$ ]] || { echo "Invalid --extension-id" >&2; exit 1; }
[[ -n "$OUTPUT_DIR" ]] || { echo "--output-dir is required" >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPANION_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
mkdir -p "$OUTPUT_DIR"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf -- "$WORK_DIR"' EXIT
PKG_ROOT="${WORK_DIR}/pkg"

install -d -m 0755 \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/opt/extmanager/extmanager" \
  "${PKG_ROOT}/usr/share/polkit-1/actions" \
  "${PKG_ROOT}/etc/opt/chrome/native-messaging-hosts" \
  "${PKG_ROOT}/etc/chromium/native-messaging-hosts" \
  "${PKG_ROOT}/usr/share/applications"

for pyfile in "${COMPANION_DIR}/extmanager/"*.py; do
  install -m 0644 "$pyfile" "${PKG_ROOT}/opt/extmanager/extmanager/$(basename "$pyfile")"
done
install -m 0755 "${COMPANION_DIR}/ext_manager_host.py" "${PKG_ROOT}/opt/extmanager/ext_manager_host.py"

cat > "${PKG_ROOT}/opt/extmanager/policy_helper.py" <<'EOF'
#!/usr/bin/env python3
"""Root-owned launcher for ExtManager privileged policy helper."""
import sys

_INSTALL_DIR = "/opt/extmanager"
if _INSTALL_DIR not in sys.path:
    sys.path.insert(0, _INSTALL_DIR)

from extmanager.policy_helper import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
EOF
chmod 0644 "${PKG_ROOT}/opt/extmanager/policy_helper.py"

cat > "${PKG_ROOT}/opt/extmanager/policy-helper" <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/python3 -I /opt/extmanager/policy_helper.py "$@"
EOF
chmod 0755 "${PKG_ROOT}/opt/extmanager/policy-helper"

cat > "${PKG_ROOT}/opt/extmanager/ext_manager_host.sh" <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/python3 -I /opt/extmanager/ext_manager_host.py "$@"
EOF
chmod 0755 "${PKG_ROOT}/opt/extmanager/ext_manager_host.sh"

# Validate and emit config.json + system-wide Native Messaging host manifests via Python.
PYTHONPATH="${COMPANION_DIR}" python3 -c '
import json, sys
from extmanager.config import KEY_ID_RE, decode_pubkey_b64
from extmanager.validation import is_allowed_update_url, is_valid_api_base_url

cfg_out, chrome_manifest, chromium_manifest, template_path, ext_id, mgr_url, sig_key, api_base = sys.argv[1:9]

signing_keys = {}
if sig_key:
    kid, b64 = sig_key.split(":", 1)
    if not KEY_ID_RE.fullmatch(kid):
        raise SystemExit(f"Invalid signing key id: {kid}")
    decode_pubkey_b64(b64)
    signing_keys[kid] = b64.strip()

if api_base and not is_valid_api_base_url(api_base):
    raise SystemExit(f"Invalid --api-base-url: {api_base}")

if mgr_url and not is_allowed_update_url(mgr_url):
    raise SystemExit(f"Invalid --manager-update-url: {mgr_url}")

cfg = {
    "allowed_github_owners": [],
    "signing_keys": signing_keys,
    "r2_public_host": None,
    "api_base_url": api_base.rstrip("/") if api_base else None,
    "browser": "chrome",
    "helper_path": "/opt/extmanager/policy-helper",
    "manager_extension_id": ext_id,
    "manager_update_url": mgr_url.strip() if mgr_url else None,
}
with open(cfg_out, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")

with open(template_path, "r", encoding="utf-8") as fh:
    manifest = json.load(fh)
manifest["path"] = "/opt/extmanager/ext_manager_host.sh"
manifest["allowed_origins"] = [f"chrome-extension://{ext_id}/"]
for dest in (chrome_manifest, chromium_manifest):
    with open(dest, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")
' \
  "${PKG_ROOT}/opt/extmanager/config.json" \
  "${PKG_ROOT}/etc/opt/chrome/native-messaging-hosts/com.extmanager.host.json" \
  "${PKG_ROOT}/etc/chromium/native-messaging-hosts/com.extmanager.host.json" \
  "${COMPANION_DIR}/manifest/com.extmanager.host.json.template" \
  "$EXTENSION_ID" \
  "$MANAGER_UPDATE_URL" \
  "$SIGNING_PUBKEY" \
  "$API_BASE_URL"
chmod 0644 \
  "${PKG_ROOT}/opt/extmanager/config.json" \
  "${PKG_ROOT}/etc/opt/chrome/native-messaging-hosts/com.extmanager.host.json" \
  "${PKG_ROOT}/etc/chromium/native-messaging-hosts/com.extmanager.host.json"

install -m 0644 \
  "${COMPANION_DIR}/polkit/com.extmanager.policy.policy.template" \
  "${PKG_ROOT}/usr/share/polkit-1/actions/com.extmanager.policy.policy"

cat > "${PKG_ROOT}/usr/share/applications/extmanager-handler.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=ExtManager Companion
Comment=Install and manage approved Chrome extensions and desktop tools
Exec=/opt/extmanager/ext_manager_host.sh --handle-uri %u
Terminal=false
NoDisplay=true
MimeType=x-scheme-handler/extmanager;
EOF
chmod 0644 "${PKG_ROOT}/usr/share/applications/extmanager-handler.desktop"

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: extmanager-companion
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Depends: python3 (>= 3.8)
Recommends: policykit-1 | pkexec, zenity | kdialog
Maintainer: ExtManager <noreply@github.com>
Homepage: ${API_BASE_URL:-https://github.com/danprav04/ext-manager}
Description: ExtManager native messaging companion host
 Installs the root-owned ExtManager native messaging helper, Polkit policy,
 system-wide Chrome/Chromium host manifests, and fixed-target extmanager://
 protocol handler for one-click setup.
EOF

cat > "${PKG_ROOT}/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postinst"

cat > "${PKG_ROOT}/DEBIAN/postrm" <<'EOF'
#!/usr/bin/env bash
set -e
if [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  rm -rf /opt/extmanager/extmanager/__pycache__ /opt/extmanager/__pycache__ \
    /opt/extmanager/policy.lock /opt/extmanager/used_jtis.json || true
  rmdir /opt/extmanager/extmanager /opt/extmanager >/dev/null 2>&1 || true
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  fi
fi
exit 0
EOF
chmod 0755 "${PKG_ROOT}/DEBIAN/postrm"

OUT_FILE="${OUTPUT_DIR}/extmanager-companion_${VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "$PKG_ROOT" "$OUT_FILE"
printf 'Built %s\n' "$OUT_FILE"
