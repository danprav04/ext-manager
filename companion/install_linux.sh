#!/usr/bin/env bash
set -euo pipefail

# ExtManager companion installer for Linux (v2 — Chrome / Chromium).
# Installs the privileged helper wrapper, package, and signing keyring root-owned
# under /opt/extmanager/, installs the Polkit action file, and writes the per-user
# Native Messaging host manifest.

readonly INSTALL_DIR="/opt/extmanager"
readonly HOST_NAME="com.extmanager.host"
readonly POLKIT_ACTION_DEST="/usr/share/polkit-1/actions/com.extmanager.policy.policy"
readonly PYTHON_BIN="/usr/bin/python3"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR

EXTENSION_ID=""
BROWSER="chrome"
R2_HOST=""
API_BASE_URL=""
MANAGER_UPDATE_URL=""
UNINSTALL=0
GITHUB_OWNERS=()
SIGNING_PUBKEYS=()

usage() {
  cat <<'EOF'
Usage:
  install_linux.sh --extension-id <32-char a-p id> [--signing-pubkey <kid>:<b64> ...]
                   [--github-owner <owner> ...] [--r2-host <hostname>]
                   [--api-base-url <https-origin>] [--manager-update-url <https-url>]
                   [--browser chrome|chromium]
  install_linux.sh --uninstall [--browser chrome|chromium]

Options:
  --extension-id <id>          Required for install. Must match ^[a-p]{32}$.
  --signing-pubkey <kid>:<b64> Optional (repeatable). Pinned Ed25519 32-byte public key.
  --github-owner <owner>       Optional (repeatable). Restricts GitHub URLs to owner(s).
  --r2-host <hostname>         Optional Cloudflare R2 public download hostname (not IP).
  --api-base-url <url>         Optional HTTPS API origin allowed for toolToken launch injection.
  --manager-update-url <url>   Optional HTTPS update.xml URL for standalone extmanager://install-manager.
  --browser <name>             Target browser: chrome (default) or chromium.
  --uninstall                  Remove /opt/extmanager, Polkit action, user manifest, and URI handler.
  -h, --help                   Show this help message.
EOF
}

die() {
  printf 'Error: %s\n' "$1" >&2
  exit 1
}

warn() {
  printf 'Warning: %s\n' "$1" >&2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --extension-id)
      [[ $# -ge 2 ]] || die "--extension-id requires a value"
      EXTENSION_ID="$2"
      shift 2
      ;;
    --signing-pubkey)
      [[ $# -ge 2 ]] || die "--signing-pubkey requires <kid>:<b64>"
      SIGNING_PUBKEYS+=("$2")
      shift 2
      ;;
    --github-owner)
      [[ $# -ge 2 ]] || die "--github-owner requires a value"
      GITHUB_OWNERS+=("$2")
      shift 2
      ;;
    --r2-host)
      [[ $# -ge 2 ]] || die "--r2-host requires a hostname"
      R2_HOST="$2"
      shift 2
      ;;
    --api-base-url)
      [[ $# -ge 2 ]] || die "--api-base-url requires an https origin"
      API_BASE_URL="$2"
      shift 2
      ;;
    --manager-update-url)
      [[ $# -ge 2 ]] || die "--manager-update-url requires an https URL"
      MANAGER_UPDATE_URL="$2"
      shift 2
      ;;
    --browser)
      [[ $# -ge 2 ]] || die "--browser requires a value"
      BROWSER="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown option: $1"
      ;;
  esac
done

case "$BROWSER" in
  chrome|chromium) ;;
  *) die "--browser must be 'chrome' or 'chromium'" ;;
esac

resolve_user_home() {
  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    local entry
    entry="$(getent passwd "${SUDO_USER}" || true)"
    if [[ -n "$entry" ]]; then
      printf '%s\n' "$entry" | cut -d: -f6
      return
    fi
  fi
  printf '%s\n' "${HOME}"
}

manifest_path_for_browser() {
  local browser_name="$1"
  local user_home="$2"
  local config_root="${XDG_CONFIG_HOME:-${user_home}/.config}"
  if [[ "$browser_name" == "chromium" ]]; then
    printf '%s/chromium/NativeMessagingHosts/%s.json\n' "$config_root" "$HOST_NAME"
  else
    printf '%s/google-chrome/NativeMessagingHosts/%s.json\n' "$config_root" "$HOST_NAME"
  fi
}

run_privileged() {
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  elif command -v pkexec >/dev/null 2>&1; then
    pkexec "$@"
  else
    die "Need root privileges (sudo or pkexec) to modify ${INSTALL_DIR}"
  fi
}

USER_HOME="$(resolve_user_home)"
MANIFEST_PATH="$(manifest_path_for_browser "$BROWSER" "$USER_HOME")"

if [[ "$UNINSTALL" -eq 1 ]]; then
  printf 'Removing %s and Polkit action ...\n' "$INSTALL_DIR"
  if [[ -d "$INSTALL_DIR" ]]; then
    run_privileged rm -rf -- "$INSTALL_DIR"
  fi
  if [[ -f "$POLKIT_ACTION_DEST" ]]; then
    run_privileged rm -f -- "$POLKIT_ACTION_DEST"
  fi
  if [[ -f "$MANIFEST_PATH" ]]; then
    rm -f -- "$MANIFEST_PATH"
    printf 'Removed manifest: %s\n' "$MANIFEST_PATH"
  fi
  DESKTOP_HANDLER="${XDG_DATA_HOME:-${USER_HOME}/.local/share}/applications/extmanager-handler.desktop"
  if [[ -f "$DESKTOP_HANDLER" ]]; then
    rm -f -- "$DESKTOP_HANDLER"
    printf 'Removed URI handler: %s\n' "$DESKTOP_HANDLER"
  fi
  if [[ "$BROWSER" == "chromium" ]]; then
    POLICY_FILE="/etc/chromium/policies/managed/ext_manager.json"
  else
    POLICY_FILE="/etc/opt/chrome/policies/managed/ext_manager.json"
  fi
  printf 'Uninstall complete. Managed policy file (if any) was left untouched: %s\n' "$POLICY_FILE"
  exit 0
fi

# Validate required arguments.
[[ -n "$EXTENSION_ID" ]] || die "--extension-id is required for installation"
[[ "$EXTENSION_ID" =~ ^[a-p]{32}$ ]] || die "Invalid extension ID: must match ^[a-p]{32}$"

for owner in "${GITHUB_OWNERS[@]+"${GITHUB_OWNERS[@]}"}"; do
  [[ "$owner" =~ ^[A-Za-z0-9][A-Za-z0-9-]{0,38}$ ]] || die "Invalid --github-owner: ${owner}"
done

for kp in "${SIGNING_PUBKEYS[@]+"${SIGNING_PUBKEYS[@]}"}"; do
  [[ "$kp" == *:* ]] || die "Invalid --signing-pubkey (expected <kid>:<b64>): ${kp}"
done

# Check Python 3.8+ at the fixed system path used by policy_helper.py.
[[ -x "$PYTHON_BIN" ]] || die "Required system Python interpreter not found at ${PYTHON_BIN}"
"$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' \
  || die "${PYTHON_BIN} must be Python 3.8 or newer"

if ! command -v pkexec >/dev/null 2>&1; then
  warn "pkexec was not found. Install policykit-1 / polkit before installing or removing extensions."
else
  warn "Ensure a desktop polkit authentication agent is running (GNOME/KDE provide one; minimal WMs may need lxpolkit or polkit-gnome)."
fi

# Verify source files exist.
[[ -d "${SCRIPT_DIR}/extmanager" ]] || die "Missing source package: ${SCRIPT_DIR}/extmanager"
[[ -f "${SCRIPT_DIR}/ext_manager_host.py" ]] || die "Missing source file: ${SCRIPT_DIR}/ext_manager_host.py"
[[ -f "${SCRIPT_DIR}/manifest/${HOST_NAME}.json.template" ]] || die "Missing manifest template"
[[ -f "${SCRIPT_DIR}/polkit/com.extmanager.policy.policy.template" ]] || die "Missing Polkit policy template"

STAGE_DIR="$(mktemp -d)"
cleanup() {
  rm -rf -- "$STAGE_DIR"
}
trap cleanup EXIT

# Validate keyring, r2 host, api_base_url, and manager update URL and build config.json via Python (never shell interpolation).
PYTHONPATH="${SCRIPT_DIR}" "$PYTHON_BIN" -c '
import json, sys
from extmanager.config import KEY_ID_RE, decode_pubkey_b64
from extmanager.validation import is_allowed_update_url, is_valid_api_base_url, is_valid_r2_public_host

out_path, browser, r2_host, api_base, mgr_ext_id, mgr_update_url, owner_count_s = sys.argv[1:8]
owner_count = int(owner_count_s)
raw_owners = sys.argv[8 : 8 + owner_count]
raw_keys = sys.argv[8 + owner_count :]

owners = []
for o in raw_owners:
    lo = o.lower()
    if lo not in owners:
        owners.append(lo)

signing_keys = {}
for item in raw_keys:
    kid, b64 = item.split(":", 1)
    if not KEY_ID_RE.fullmatch(kid):
        raise SystemExit(f"Invalid signing key id: {kid}")
    # Strictly validate base64 decodes to 32 bytes.
    decode_pubkey_b64(b64)
    signing_keys[kid] = b64.strip()

if r2_host and not is_valid_r2_public_host(r2_host):
    raise SystemExit(f"Invalid --r2-host: {r2_host}")

if api_base and not is_valid_api_base_url(api_base):
    raise SystemExit(f"Invalid --api-base-url: {api_base}")

if mgr_update_url and not is_allowed_update_url(
    mgr_update_url,
    allowed_owners=owners,
    r2_public_host=r2_host.lower() if r2_host else None,
):
    raise SystemExit(f"Invalid --manager-update-url: {mgr_update_url}")

cfg = {
    "allowed_github_owners": owners,
    "signing_keys": signing_keys,
    "r2_public_host": r2_host.lower() if r2_host else None,
    "api_base_url": api_base.rstrip("/") if api_base else None,
    "browser": browser,
    "helper_path": "/opt/extmanager/policy-helper",
    "manager_extension_id": mgr_ext_id,
    "manager_update_url": mgr_update_url.strip() if mgr_update_url else None,
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
' "${STAGE_DIR}/config.json" "$BROWSER" "$R2_HOST" "$API_BASE_URL" "$EXTENSION_ID" "$MANAGER_UPDATE_URL" \
  "${#GITHUB_OWNERS[@]}" \
  "${GITHUB_OWNERS[@]+"${GITHUB_OWNERS[@]}"}" \
  "${SIGNING_PUBKEYS[@]+"${SIGNING_PUBKEYS[@]}"}"

# Thin isolated Python launcher.
cat > "${STAGE_DIR}/policy_helper.py" <<'EOF'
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

# Dedicated executable wrapper named in Polkit org.freedesktop.policykit.exec.path.
cat > "${STAGE_DIR}/policy-helper" <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/python3 -I /opt/extmanager/policy_helper.py "$@"
EOF

# Host launcher executed by Chrome via Native Messaging.
cat > "${STAGE_DIR}/ext_manager_host.sh" <<'EOF'
#!/usr/bin/env bash
exec /usr/bin/python3 -I /opt/extmanager/ext_manager_host.py "$@"
EOF

cat > "${STAGE_DIR}/do_install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
src_dir="$1"
stage_dir="$2"
install_dir="$3"
polkit_dest="$4"

install -d -o root -g root -m 0755 "$install_dir"
install -d -o root -g root -m 0755 "${install_dir}/extmanager"
for pyfile in "${src_dir}/extmanager/"*.py; do
  install -o root -g root -m 0644 "$pyfile" "${install_dir}/extmanager/$(basename "$pyfile")"
done
install -o root -g root -m 0755 "${src_dir}/ext_manager_host.py" "${install_dir}/ext_manager_host.py"
install -o root -g root -m 0644 "${stage_dir}/policy_helper.py" "${install_dir}/policy_helper.py"
install -o root -g root -m 0755 "${stage_dir}/policy-helper" "${install_dir}/policy-helper"
install -o root -g root -m 0755 "${stage_dir}/ext_manager_host.sh" "${install_dir}/ext_manager_host.sh"
install -o root -g root -m 0644 "${stage_dir}/config.json" "${install_dir}/config.json"

polkit_dir="$(dirname "$polkit_dest")"
if [[ -d "$polkit_dir" ]]; then
  install -o root -g root -m 0644 "${src_dir}/polkit/com.extmanager.policy.policy.template" "$polkit_dest"
fi
EOF
chmod 0755 "${STAGE_DIR}/do_install.sh"

run_privileged bash "${STAGE_DIR}/do_install.sh" "$SCRIPT_DIR" "$STAGE_DIR" "$INSTALL_DIR" "$POLKIT_ACTION_DEST"

MANIFEST_DIR="$(dirname "$MANIFEST_PATH")"
mkdir -p "$MANIFEST_DIR"

"$PYTHON_BIN" -c '
import json, sys
template_path, out_path, host_path, ext_id = sys.argv[1:5]
with open(template_path, "r", encoding="utf-8") as fh:
    manifest = json.load(fh)
manifest["path"] = host_path
manifest["allowed_origins"] = [f"chrome-extension://{ext_id}/"]
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2)
    fh.write("\n")
' "${SCRIPT_DIR}/manifest/${HOST_NAME}.json.template" \
  "$MANIFEST_PATH" \
  "${INSTALL_DIR}/ext_manager_host.sh" \
  "$EXTENSION_ID"

chmod 0644 "$MANIFEST_PATH"
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" && "$(id -u)" -eq 0 ]]; then
  chown "${SUDO_USER}:${SUDO_GID:-${SUDO_USER}}" "$MANIFEST_DIR" "$MANIFEST_PATH" || true
fi

APPS_DIR="${XDG_DATA_HOME:-${USER_HOME}/.local/share}/applications"
DESKTOP_HANDLER="${APPS_DIR}/extmanager-handler.desktop"
mkdir -p "$APPS_DIR"
cat > "$DESKTOP_HANDLER" <<EOF
[Desktop Entry]
Type=Application
Name=ExtManager Companion
Exec=${INSTALL_DIR}/ext_manager_host.sh --handle-uri %u
Terminal=false
NoDisplay=true
MimeType=x-scheme-handler/extmanager;
EOF
chmod 0644 "$DESKTOP_HANDLER"
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" && "$(id -u)" -eq 0 ]]; then
  chown "${SUDO_USER}:${SUDO_GID:-${SUDO_USER}}" "$APPS_DIR" "$DESKTOP_HANDLER" || true
fi
if command -v xdg-mime >/dev/null 2>&1; then
  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" && "$(id -u)" -eq 0 ]]; then
    sudo -u "$SUDO_USER" xdg-mime default extmanager-handler.desktop x-scheme-handler/extmanager >/dev/null 2>&1 || true
  else
    xdg-mime default extmanager-handler.desktop x-scheme-handler/extmanager >/dev/null 2>&1 || true
  fi
fi

printf 'Installed ExtManager companion v2 to %s\n' "$INSTALL_DIR"
printf 'Installed Polkit action (if polkit dir exists): %s\n' "$POLKIT_ACTION_DEST"
printf 'Installed native messaging manifest to %s\n' "$MANIFEST_PATH"
printf 'Installed extmanager:// URI handler to %s\n' "$DESKTOP_HANDLER"
printf 'Reload policies at chrome://policy after installing an extension.\n'
