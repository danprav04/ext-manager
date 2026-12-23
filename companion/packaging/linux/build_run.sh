#!/usr/bin/env bash
set -euo pipefail

# Builds a universal single-file self-extracting Linux installer (.run) for
# non-Debian distros (Fedora, Arch, openSUSE, etc.) with baked-in defaults.

VERSION=""
ARCH=""
TARBALL=""
EXTENSION_ID=""
MANAGER_UPDATE_URL=""
SIGNING_PUBKEY=""
API_BASE_URL=""
OUTPUT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --tarball) TARBALL="$2"; shift 2 ;;
    --extension-id) EXTENSION_ID="$2"; shift 2 ;;
    --manager-update-url) MANAGER_UPDATE_URL="$2"; shift 2 ;;
    --signing-pubkey) SIGNING_PUBKEY="$2"; shift 2 ;;
    --api-base-url) API_BASE_URL="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; exit 1 ;;
  esac
done

[[ -n "$VERSION" && "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$ ]] || { echo "Invalid --version" >&2; exit 1; }
[[ "$ARCH" == "linux-x64" || "$ARCH" == "linux-arm64" ]] || { echo "--arch must be linux-x64 or linux-arm64" >&2; exit 1; }
[[ -f "$TARBALL" ]] || { echo "Missing --tarball: $TARBALL" >&2; exit 1; }
[[ "$EXTENSION_ID" =~ ^[a-p]{32}$ ]] || { echo "Invalid --extension-id" >&2; exit 1; }
[[ -n "$OUTPUT_DIR" ]] || { echo "--output-dir is required" >&2; exit 1; }
# Reject shell-unsafe characters before embedding defaults in the generated stub.
for val in "$MANAGER_UPDATE_URL" "$SIGNING_PUBKEY" "$API_BASE_URL"; do
  if [[ "$val" =~ [\'\"\\\`\$\;[:cntrl:]] ]]; then
    echo "Unsafe character in installer default value" >&2
    exit 1
  fi
done

mkdir -p "$OUTPUT_DIR"
OUT_NAME="ExtManager-Companion-Setup-${VERSION}-${ARCH}.run"
OUT_FILE="${OUTPUT_DIR}/${OUT_NAME}"

cat > "$OUT_FILE" <<EOF
#!/usr/bin/env bash
set -euo pipefail

# Self-extracting single-file installer for ExtManager Companion v${VERSION} (${ARCH}).
# Double-click or run: bash "${OUT_NAME}"

DEFAULT_EXT_ID='${EXTENSION_ID}'
DEFAULT_MGR_URL='${MANAGER_UPDATE_URL}'
DEFAULT_PUBKEY='${SIGNING_PUBKEY}'
DEFAULT_API_URL='${API_BASE_URL}'
EOF

cat >> "$OUT_FILE" <<'EOF'

notify() {
  local level="$1"
  local msg="$2"
  if [[ -t 2 ]]; then
    printf '%s\n' "$msg" >&2
  fi
  if [[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]]; then
    if command -v zenity >/dev/null 2>&1; then
      zenity "--${level}" --no-markup --title "ExtManager Companion Setup" --text "$msg" >/dev/null 2>&1 || true
    elif command -v kdialog >/dev/null 2>&1; then
      if [[ "$level" == "error" ]]; then
        kdialog --title "ExtManager Companion Setup" --error "$msg" >/dev/null 2>&1 || true
      else
        kdialog --title "ExtManager Companion Setup" --msgbox "$msg" >/dev/null 2>&1 || true
      fi
    fi
  fi
}

TMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TMP_DIR"' EXIT

ARCHIVE_LINE="$(awk '/^__ARCHIVE_BELOW__$/ {print NR + 1; exit 0}' "$0")"
if [[ -z "$ARCHIVE_LINE" ]]; then
  notify error "Installer payload marker missing or corrupted."
  exit 1
fi
tail -n +"$ARCHIVE_LINE" "$0" | tar -xzf - -C "$TMP_DIR"

INSTALL_ARGS=()
if [[ $# -gt 0 ]]; then
  INSTALL_ARGS=("$@")
else
  INSTALL_ARGS=(--extension-id "$DEFAULT_EXT_ID")
  [[ -n "$DEFAULT_MGR_URL" ]] && INSTALL_ARGS+=(--manager-update-url "$DEFAULT_MGR_URL")
  [[ -n "$DEFAULT_PUBKEY" ]] && INSTALL_ARGS+=(--signing-pubkey "$DEFAULT_PUBKEY")
  [[ -n "$DEFAULT_API_URL" ]] && INSTALL_ARGS+=(--api-base-url "$DEFAULT_API_URL")
fi

# Note: install_linux.sh handles sudo/pkexec elevation internally while keeping per-user
# Native Messaging manifest & .desktop ownership correct.
if bash "${TMP_DIR}/companion/install_linux.sh" "${INSTALL_ARGS[@]}"; then
  notify info "ExtManager Companion was installed successfully. You can now click 'Launch Companion to Install' on the ExtManager website."
  exit 0
else
  notify error "ExtManager Companion installation failed. Run this file from a terminal to view details."
  exit 1
fi

__ARCHIVE_BELOW__
EOF

cat "$TARBALL" >> "$OUT_FILE"
chmod 0755 "$OUT_FILE"
printf 'Built %s\n' "$OUT_FILE"
