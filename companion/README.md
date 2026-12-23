# ExtManager Companion (`com.extmanager.host`, v2)

Python 3.8+ standard-library-only Chrome Native Messaging host and privileged policy helper for unified management of Chrome extensions and utility apps.

## Security Architecture (v2)

- **Vendored RFC 8032 Ed25519 verifier (`ed25519.py`)** + **Ticket verification (`tickets.py`)** — Every install/update/uninstall of a Chrome extension or utility app, and every companion self-update, requires a server-signed ticket verified against the pinned `signing_keys` keyring in root/admin-owned `config.json` (plus `exp`, `platform`, `jti` anti-replay, and deep field re-validation).
- **Trusted native consent UI (`consent.py`)** — Out-of-browser confirmation prompt showing item name, type, version, OS, source URL/package ID, and grouped SHA-256 fingerprint (`MessageBoxW` on Windows; `zenity` → `kdialog` → `tkinter` on Linux; fails closed with `CONSENT_UI_UNAVAILABLE` if none exist).
- **Elevated helper hardening (`policy_helper.py`)** —
  - Re-verifies Ed25519 tickets itself against root/admin-owned `config.json` and maintains a privileged `used_jtis.json` replay cache.
  - **Windows exit-code-only contract:** never writes `result.json` or any file into user-writable temp directories (`0` = ok changed, `2` = ok unchanged, `10..32` = `NativeErrorCode`).
  - **Linux Polkit action:** `/opt/extmanager/policy-helper` wrapper registered in `/usr/share/polkit-1/actions/com.extmanager.policy.policy`.
- **Cross-process lock & state (`state.py`)** — `fcntl.flock` / `msvcrt.locking` serializes operations (`BUSY` on contention) and protects atomic `installed_apps.json` updates.
- **Secure downloader (`downloader.py`)** — HTTPS-only streaming download with per-hop redirect allowlisting (max 5 hops; allows GitHub release redirect to `objects.githubusercontent.com` / `release-assets.githubusercontent.com` when initial GitHub owner passed), 2 GiB cap, and constant-time SHA-256 verification.
- **Safe archive extraction (`extractor.py`)** — Custom zip & tar.gz validation (no bare `extractall()`): rejects zip-slip (`..`), absolute paths, drive letters, backslashes in tar names, symlinks/hardlinks, devices/FIFOs, setuid/setgid bits, >20k members, and >4 GiB uncompressed bytes.
- **Utility app engine (`installer.py`)** — `portable_archive`, `single_binary` (AppImage FUSE detection with `APPIMAGE_EXTRACT_AND_RUN=1`, never `--no-sandbox`), `installer` (Windows MOTW `Zone.Identifier` ADS, `msiexec /i`, `ShellExecuteExW`; Linux `dpkg-deb` package verification before `pkexec apt-get install`), and `package_manager` (`winget` without `--silent`, `flatpak --user`, `apt`). Anti-rollback blocks downgrades unless `allow_downgrade` is set in the signed ticket.

> **Windows / macOS Chrome Policy Caveat:**
> On Windows and macOS, Chrome only honours `ExtensionInstallForcelist` entries for **non-Web-Store** (`update.xml`) extensions on AD domain-joined, Azure AD-joined, or CBCM-enrolled devices. Unlisted Chrome Web Store extensions using `https://clients2.google.com/service/update2/crx` work on unmanaged machines too.

## Install

### Linux

```bash
./companion/install_linux.sh \
  --extension-id <32-char-manager-extension-id> \
  --signing-pubkey k1:<base64-32byte-ed25519-pubkey> \
  --github-owner my-org \
  --r2-host downloads.example.com \
  --api-base-url https://extmgr.example.com \
  --browser chrome
```

### Windows (PowerShell 5.1+)

```powershell
.\companion\install_windows.ps1 `
  -ExtensionId <32-char-manager-extension-id> `
  -SigningPubkey 'k1:<base64-32byte-ed25519-pubkey>' `
  -GithubOwner my-org `
  -R2Host downloads.example.com `
  -ApiBaseUrl https://extmgr.example.com
```

## Uninstall

- Linux: `./companion/install_linux.sh --uninstall [--browser chrome|chromium]`
- Windows: `.\companion\install_windows.ps1 -Uninstall`

Uninstall removes companion files, Polkit policy (Linux), and native messaging host registration while leaving existing browser force-install policies untouched.

## Diagnostics & Logs

- Managed tool directory:
  - Linux: `${XDG_DATA_HOME:-~/.local/share}/tool-manager` (CLI shims: `~/.local/bin/`)
  - Windows: `%LOCALAPPDATA%\ToolManager` (CLI shims: `%LOCALAPPDATA%\ToolManager\bin`)
- Rotating host logs (tokens redacted):
  - Linux: `${XDG_DATA_HOME:-~/.local/share}/extmanager/host.log`
  - Windows: `%LOCALAPPDATA%\ExtManager\host.log`
- Reload Chrome policies at `chrome://policy`.

## Running Tests

```bash
python3 -m unittest discover -s companion/tests -t companion -v
```
