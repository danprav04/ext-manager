# ExtManager — Unified Tool & Extension Manager

ExtManager is a self-hosted internal catalog for managing **Chrome extensions** and **desktop utility apps** across Windows and Linux. Authorized users browse their approved software via a dual-mode web portal or a Chrome MV3 extension, verify SHA-256 checksums, and optionally hand off **Ed25519-signed** installs and updates to a lightweight Python companion app with zero third-party dependencies.

- **Operations & day-to-day flows (setup, onboarding, releasing, updating, troubleshooting):** [docs/operations-and-flows.md](docs/operations-and-flows.md)
- **Chrome Web Store review & compliance pack:** [docs/chrome-web-store-submission.md](docs/chrome-web-store-submission.md)
- **Security architecture, STRIDE threat model & key rotation:** [docs/security.md](docs/security.md)
- **Companion host details:** [companion/README.md](companion/README.md)

---

## Architecture Overview

```mermaid
flowchart LR
  User["Team Member"]
  Portal["Web Portal & Admin UI<br/>(admin-web, same-origin SPA)"]
  Ext["Manager Extension<br/>(MV3, Chrome 116+)"]
  Worker["Cloudflare Worker<br/>(Hono API + CRX/Omaha Proxy)"]
  D1[("Cloudflare D1<br/>(SQLite)")]
  Google["Google OAuth 2.0 &<br/>Chrome Policy API (CBCM)"]
  Host["Release Hosting<br/>(GitHub Releases / R2 / CWS)"]
  Comp["Companion Host<br/>(com.extmanager.host, Py 3.8+)"]
  Helper["Privileged Helper<br/>(Polkit / UAC exit-code-only)"]
  OS["Chrome Policy /<br/>Per-User Managed Apps"]

  User --> Portal
  User --> Ext
  Portal -->|"Cookie em_session + X-EM-CSRF"| Worker
  Portal -->|"1-click same-origin .crx"| Worker
  Ext -->|"Bearer token (PKCE)"| Worker
  Worker <--> D1
  Worker <--> Google
  Worker -->|"Release Importer + CRX Edge Cache"| Host
  Ext -->|"Native Messaging (signed ticket)"| Comp
  Comp -->|"Native consent + HTTPS SHA-256"| Host
  Comp -->|"Per-user utility apps"| OS
  Comp -->|"Linux fallback & self-update"| Helper
  Helper --> OS
```

| Component | Path | Responsibility |
| --- | --- | --- |
| **Backend API & Hosting** | `backend/` | Cloudflare Worker (Hono + Zod + D1) handling Google OAuth/PKCE, RBAC, step-up re-auth, AES-256-GCM secrets vault, tool-scoped secret tokens, Ed25519 ticket signing, server-side GitHub Release importer, Chrome Policy API Cloud Allowlist sync (`AppExtensionInstallSources` + `ALLOWED` + `AppInstallationUrl`), unauthenticated Omaha/CRX3 proxy (`/api/extensions/update.xml`, `/api/extensions/crx/:id.crx` with edge caching, `/api/extensions/install/:id`), daily cleanup cron, and static asset serving for `admin-web/dist` (including `/privacy`). |
| **Web Portal & Admin UI** | `admin-web/` | React + Vite + Tailwind SPA served from the same Worker origin so session cookies stay first-party (`HttpOnly; Secure; SameSite=Lax`). Dual-mode: **Catalog** (with 1-click **Install in Chrome**) for all signed-in users; **Items**, **Access Control**, **Secrets**, **Companion Releases**, **Chrome Policy**, and **Audit Logs** for admins. |
| **Manager Chrome Extension** | `extension/` | MV3 extension (`Team Tool & Extension Catalog`, Chrome 116+). Supports 1-click **Install / Update in Chrome** (no Companion/UAC required on Windows with CBCM Cloud Allowlist), 1-click **Enable / Disable** toggle (`chrome.management.setEnabled`), native **Uninstall**, local status matching, Demo Mode, and Companion hand-offs for desktop utility apps. |
| **Desktop Companion App** | `companion/` | Pure Python 3.8+ stdlib Native Messaging host (`com.extmanager.host`) and privileged policy helper (`policy_helper.py`). On Windows, one-file installers enroll Chrome into CBCM (refusing to overwrite or delete another organization's enrollment token). Verifies Ed25519 tickets via vendored RFC 8032 verifier, displays native OS consent dialogs, manages per-user desktop utility apps, delivers tool secrets, and provides Linux Chrome policy fallback. |
| **Shared Contracts** | `shared/` | TypeScript types, ticket schemas, native messaging protocol v2 definitions, Chrome Policy sync types, and strict validators shared by `backend/`, `admin-web/`, and `extension/` (mirrored in `companion/extmanager/validation.py`). |

---

## Prerequisites & Quickstart

- **Node.js 22+** and **pnpm 9** (`packageManager` is pinned to `pnpm@9.15.0`)
- **Wrangler 4** (installed in `backend/devDependencies` as `^4.177.0`) and a Cloudflare account (for deployment)
- **Python 3.8+** (standard library only — no `pip` dependencies) on end-user machines running the Companion (on Windows, install from [python.org](https://www.python.org/); the Microsoft Store alias stub is rejected)
- **Google Cloud project** for OAuth 2.0 credentials
- Optional: `openssl` for generating random secrets (`JWT_SECRET`, `MASTER_ENCRYPTION_KEY`)

Install workspace dependencies from the repository root:

```bash
pnpm install
```

---

## Step 1: Pin the Manager Chrome Extension ID

Pinning the extension ID keeps `chrome-extension://<EXTENSION_ID>` stable across unpacked dev builds and matches both `MANAGER_EXTENSION_ID` in the Worker and `allowed_origins` in the Companion's Native Messaging manifest.

```bash
pnpm --filter @extmanager/extension gen-key
```

This runs `extension/scripts/gen-key.mjs`:
- Writes an RSA-2048 private key to `extension/keys/extension-key.pem` (gitignored, mode `0600`). **Back it up securely and never commit it.**
- Prints:
  - `EXTENSION_ID` — 32-character `[a-p]{32}` ID
  - `EXTENSION_ORIGIN` — `chrome-extension://<EXTENSION_ID>`
  - `REDIRECT_URL` — `https://<EXTENSION_ID>.chromiumapp.org/cb` (used internally by `chrome.identity.launchWebAuthFlow`)
  - `EXTENSION_PUBLIC_KEY` — base64 DER public key (no PEM headers)

Pass `--force` only if you intentionally want to rotate the pinned extension ID.

Configure `extension/.env` (copied from `extension/.env.example`):

```dotenv
VITE_API_BASE_URL=https://ext-manager.example.workers.dev
# Optional (defaults to VITE_API_BASE_URL):
# VITE_ADMIN_WEB_URL=https://ext-manager.example.workers.dev
VITE_COMPANION_RELEASES_URL=https://github.com/your-org/ext-manager/releases
EXTENSION_PUBLIC_KEY=<paste EXTENSION_PUBLIC_KEY>
```

Build the extension:

```bash
pnpm build:extension
```

The production bundle is written to `extension/dist/`.

---

## Step 2: Generate the Ed25519 Ticket-Signing Keypair

Every install, update, and uninstall ticket (plus every Companion self-update ticket) is signed by the Worker with Ed25519 and verified offline by the Companion and privileged helper against a pinned keyring.

```bash
node backend/scripts/gen-signing-key.mjs
```

It outputs:
- `SIGNING_KEY_ID` — suggested key ID (e.g. `k20261223`) → set in `backend/wrangler.toml` `[vars]`
- `SIGNING_PRIVATE_KEY` — base64 PKCS#8 DER private key → store **only** via `wrangler secret put SIGNING_PRIVATE_KEY` (never commit it)
- `COMPANION_SIGNING_PUBKEY` — raw 32-byte Ed25519 public key (base64)
- `INSTALLER_FLAG` — ready-to-use `--signing-pubkey "<kid>:<b64>"` flag for the Companion installers

See [docs/security.md](docs/security.md#signing-key-rotation-runbook) for zero-downtime key rotation using multiple `signing_keys` entries.

---

## Step 3: Google OAuth 2.0 Setup (Production Mode — No 100-Test-User Cap)

ExtManager requests **only** the three basic non-sensitive OpenID Connect scopes: `openid`, `email`, and `profile`.

1. Open the [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Navigate to **APIs & Services → OAuth consent screen** (or **Google Auth Platform**):
   - Select **External** (or **Internal** if every user belongs to the same Google Workspace organization).
   - Fill in the App Name (e.g., `ExtManager`), User Support Email, Developer Contact Email.
   - Set **Application home page** to `https://<your-worker>` and **Privacy policy link** to `https://<your-worker>/privacy`.
   - Confirm only the non-sensitive scopes `openid`, `email`, and `profile` are listed.
3. **Publish App to Production:**
   - Under **Audience / Publishing status**, click **Publish App** to move from *Testing* to *In production*.
   - **Why no verification review is required:** Google only mandates sensitive/restricted scope verification when an app requests sensitive or restricted scopes (or uploads a brand logo for verified display). Because ExtManager uses only `openid`, `email`, and `profile`, publishing to Production immediately removes the **100-test-user cap** and prevents test-mode 7-day token expiration without waiting on a verification review.
   - Access is still strictly restricted inside ExtManager by `ALLOWED_EMAIL_DOMAINS`, explicit `item_access` grants, and admin approval.
4. Navigate to **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
   - Application type: **Web application**
   - Authorized redirect URIs — add **exactly one** production URI:
     ```text
     https://<your-worker>/auth/callback
     ```
     *(If developing locally, also add `http://localhost:8787/auth/callback` — ideally on a separate dev OAuth client.)*
   - Note: You do **not** register `https://<EXTENSION_ID>.chromiumapp.org/cb` in Google Cloud Console. The extension authenticates through the Worker's `/auth/google?client=extension` endpoint and exchanges a 60-second PKCE-bound handoff code at `POST /auth/token`.
5. Save the generated **Client ID** (`GOOGLE_CLIENT_ID`) and **Client Secret** (`GOOGLE_CLIENT_SECRET`).

---

## Step 4: Cloudflare D1 & Worker Deployment

### 4.1 Create the D1 Database

From the repository root:

```bash
pnpm --filter @extmanager/backend exec wrangler d1 create ext-manager
```

Copy the returned `database_id` into `backend/wrangler.toml` under `[[d1_databases]]`:

```toml
[[d1_databases]]
binding = "DB"
database_name = "ext-manager"
database_id = "<your-d1-database-id>"
migrations_dir = "migrations"
```

### 4.2 Configure `[vars]` in `backend/wrangler.toml`

| Variable | Required | Description |
| --- | --- | --- |
| `GOOGLE_CLIENT_ID` | Yes | OAuth 2.0 Web Application Client ID from Step 3. |
| `PUBLIC_BASE_URL` | Yes | Worker HTTPS origin, e.g. `https://ext-manager.<subdomain>.workers.dev` or custom domain. Used for `/auth/callback`. |
| `ADMIN_WEB_ORIGIN` | Yes | Exact origin allowed for cookie-authenticated CORS + CSRF checks. Typically identical to `PUBLIC_BASE_URL`. |
| `MANAGER_EXTENSION_ID` | Yes | 32-char `[a-p]{32}` ID from Step 1. |
| `ADMIN_EMAIL` | Yes | Lowercase email automatically promoted to `admin` on first verified Google login. |
| `SIGNING_KEY_ID` | Yes | Active key ID matching `SIGNING_PRIVATE_KEY` (e.g. `k20261223`; default fallback `k1`). |
| `ALLOWED_EMAIL_DOMAINS` | Optional | Comma-separated allowlist (e.g. `acme.com,subsidiary.com`). Empty allows any verified Google email. |
| `ALLOWED_GITHUB_OWNERS` | Optional | Comma-separated GitHub org/user allowlist for downloads and the Release Importer (e.g. `my-org,my-team`). |
| `R2_PUBLIC_HOST` | Optional | Custom public hostname (non-IP, no scheme/path) for Cloudflare R2 artifact hosting, e.g. `downloads.example.com`. |
| `AUDIT_RETENTION_DAYS` | Optional | Days to keep `audit_logs` before scheduled purge (default `"365"`). |

`backend/wrangler.toml` also configures:
- `[assets]` serving `../admin-web/dist` with `not_found_handling = "single-page-application"` and `run_worker_first = ["/api/*", "/auth/*"]`
- `[triggers]` daily cron `"17 3 * * *"` (03:17 UTC) purging expired sessions, tool tokens, OAuth states, auth handoffs, and aged audit logs
- `[observability]` with `redact_query_string = true` so OAuth callback query parameters are not logged

### 4.3 Apply D1 Migrations

```bash
pnpm --filter @extmanager/backend db:migrate:remote
```

### 4.4 Set Worker Secrets

Generate `JWT_SECRET` and `MASTER_ENCRYPTION_KEY` (each must be strong random bytes; `MASTER_ENCRYPTION_KEY` **must** decode from base64 to **exactly 32 bytes**):

```bash
openssl rand -base64 32   # run once for JWT_SECRET, once for MASTER_ENCRYPTION_KEY
```

Store all secrets with Wrangler (never put them in `wrangler.toml`):

```bash
pnpm --filter @extmanager/backend exec wrangler secret put GOOGLE_CLIENT_SECRET
pnpm --filter @extmanager/backend exec wrangler secret put JWT_SECRET
pnpm --filter @extmanager/backend exec wrangler secret put MASTER_ENCRYPTION_KEY
pnpm --filter @extmanager/backend exec wrangler secret put SIGNING_PRIVATE_KEY
# Optional — strongly recommended to avoid the 60 req/h anonymous GitHub API limit on shared Worker egress IPs:
pnpm --filter @extmanager/backend exec wrangler secret put GITHUB_TOKEN
```

### 4.5 Build `admin-web` & Deploy

```bash
pnpm deploy
```

This runs `pnpm build:admin && pnpm --filter @extmanager/backend deploy`. Verify `https://<your-worker>/privacy` returns HTTP `200` without authentication.

### 4.6 Local Development Workflow

1. Copy `backend/.dev.vars.example` to `backend/.dev.vars` and fill in your local secrets and vars (`PUBLIC_BASE_URL="http://localhost:8787"`, `ADMIN_WEB_ORIGIN="http://localhost:8787"`).
2. Migrate the local D1 database:
   ```bash
   pnpm --filter @extmanager/backend db:migrate:local
   ```
3. Start the Worker dev server:
   ```bash
   pnpm --filter @extmanager/backend dev
   ```
4. Build the extension pointing at `http://localhost:8787`:
   ```bash
   VITE_API_BASE_URL=http://localhost:8787 EXTENSION_PUBLIC_KEY=<key> pnpm build:extension
   ```
5. Load `extension/dist` as an unpacked extension at `chrome://extensions` (enable Developer Mode).

---

## Step 5: Hosting Extensions (`.crx` + `update.xml`) & Desktop Utility Apps

Only allowlisted HTTPS hosts are accepted by the backend and Companion:
- `github.com`, `raw.githubusercontent.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, and `*.github.io` (restricted to `ALLOWED_GITHUB_OWNERS` / `--github-owner` when configured)
- Optional Cloudflare R2 public hostname configured via `R2_PUBLIC_HOST` / `--r2-host`
- `https://clients2.google.com/service/update2/crx` (**Chrome extensions only** — recommended for Windows!)

### Option A: Hosting a Chrome Extension via Unlisted CWS (Recommended for Windows)

Publish your internal Chrome extension as **Unlisted** on the Chrome Web Store, then set its `update_xml_url` in ExtManager to:

```text
https://clients2.google.com/service/update2/crx
```

This works with `ExtensionInstallForcelist` on **all** Windows machines, including unmanaged devices.

### Option B: Self-Hosted `.crx` + `update.xml` on GitHub Releases

1. Pack your extension to a `.crx` (e.g., via Chrome's `chrome://extensions` → **Pack extension**, reusing your RSA private key so the extension ID stays fixed).
2. Create an `update.xml` pointing `codebase` at the HTTPS release asset URL:
   ```xml
   <?xml version="1.0" encoding="UTF-8"?>
   <gupdate xmlns="http://www.google.com/update2/response" protocol="2.0">
     <app appid="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
       <updatecheck
         codebase="https://github.com/my-org/my-ext/releases/download/v1.2.3/my-ext-1.2.3.crx"
         version="1.2.3" />
     </app>
   </gupdate>
   ```
3. Upload both `my-ext-1.2.3.crx` and `update.xml` to the GitHub Release (or host `update.xml` on GitHub Pages / R2).

### Desktop Utility Apps & GitHub Release Auto-Importer

In the Admin Web UI (**Items → Import from GitHub Release**, backed by `POST /api/admin/github/import`), paste `owner/repo` (and optional tag) to pre-fill an item and its per-platform artifacts. The importer runs server-side so the Admin CSP stays `connect-src 'self'`.

The importer classifies assets automatically by filename:
- **OS:** `win`, `windows`, `win32`, `win64`, `.msi`, `.exe` → Windows; `linux`, `appimage`, `deb`, `.deb`, `.appimage` → Linux
- **Arch:** `arm64`, `aarch64` → `arm64`; `x64`, `x86_64`, `amd64`, `win64` → `x64`
- **Strategy:** `.zip` → `portable_archive` (`zip`); `.tar.gz`/`.tgz` → `portable_archive` (`tar.gz`); `.appimage` → `single_binary`; `.msi` → `installer` (`msi`); `.deb` → `installer` (`deb`); `.exe` with `setup`/`install`/`installer` → `installer` (`exe`), otherwise `single_binary`

Generate and upload a `SHA256SUMS.txt` alongside your release assets so checksums import automatically:

```bash
sha256sum mytool-1.2.3-linux-x64.tar.gz mytool-1.2.3-win-x64.zip > SHA256SUMS.txt
```

Supported checksum filenames (max **1 MiB**): `SHA256SUMS`, `SHA256SUMS.txt`, `checksums.txt`, `checksums.sha256`, `sha256.txt`, `shasums256.txt`, or per-asset `<filename>.sha256` / `<filename>.sha256sum`. If no checksum file is present, admins can click to compute a server-side SHA-256 hash (`POST /api/admin/github/compute-sha256`, capped at **512 MiB** and labelled as server-computed TOFU). Always review and save — saving requires step-up authentication (fresh Google sign-in within 10 minutes).

### Optional: Cloudflare R2 Public Bucket

To host artifacts (or Companion self-update archives) on Cloudflare R2:
1. Connect a custom public domain (e.g., `downloads.example.com`) to your R2 bucket (HTTPS only, no IP literal).
2. Set `R2_PUBLIC_HOST = "downloads.example.com"` in `backend/wrangler.toml`.
3. Pass `--r2-host downloads.example.com` (Linux) or `-R2Host downloads.example.com` (Windows) when installing the Companion.

To publish **Companion self-update archives**, upload the archive + SHA-256 to GitHub Releases or R2 and register it in the Admin Web **Companion Releases** tab (`PUT /api/admin/companion-releases/:platform`, requires step-up auth).

---

## Step 6: Installing the Companion App (Windows & Linux)

The Companion is shipped as Python 3.8+ source plus installer scripts (no external packages). Pass the Extension ID (Step 1) and Ed25519 public key (Step 2). Repeat `--signing-pubkey` / `--github-owner` (Linux) or pass comma-separated arrays (Windows) to pin multiple keys or GitHub owners.

### Linux (Chrome or Chromium)

```bash
./companion/install_linux.sh \
  --extension-id <32-char-manager-extension-id> \
  --signing-pubkey k20261223:<base64-32byte-ed25519-pubkey> \
  --github-owner my-org \
  --r2-host downloads.example.com \
  --api-base-url https://ext-manager.example.workers.dev \
  --browser chrome
```

Pass `--browser chromium` for Chromium. The installer sets up:
- Root-owned files under `/opt/extmanager/` (including `policy-helper`, `config.json`, `ext_manager_host.sh`)
- Polkit action at `/usr/share/polkit-1/actions/com.extmanager.policy.policy` (`com.extmanager.policy.exec`)
- Per-user Native Messaging manifest at `~/.config/google-chrome/NativeMessagingHosts/com.extmanager.host.json` (or `chromium/NativeMessagingHosts/...`)

### Windows (PowerShell 5.1+)

If downloaded from the web, unblock the script first (see platform caveats below), then run:

```powershell
Unblock-File .\companion\install_windows.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\companion\install_windows.ps1 `
  -ExtensionId <32-char-manager-extension-id> `
  -SigningPubkey 'k20261223:<base64-32byte-ed25519-pubkey>' `
  -GithubOwner my-org `
  -R2Host downloads.example.com `
  -ApiBaseUrl https://ext-manager.example.workers.dev
```

The script self-elevates via UAC and installs:
- Admin-owned files under `%ProgramFiles%\ExtManager\` (`config.json`, `policy_helper.py`, `ext_manager_host.bat`, `com.extmanager.host.json`)
- Native Messaging registry pointers under both `HKLM\Software\Google\Chrome\NativeMessagingHosts\com.extmanager.host` and `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.extmanager.host`

### Uninstall & Local State Locations

- **Linux uninstall:** `./companion/install_linux.sh --uninstall [--browser chrome|chromium]`
- **Windows uninstall:** `.\companion\install_windows.ps1 -Uninstall`

Uninstall removes Companion files, Polkit action (Linux), and Native Messaging host registration, while leaving existing Chrome `ExtensionInstallForcelist` policies untouched.

| Data | Linux | Windows |
| --- | --- | --- |
| Managed utility apps & `installed_apps.json` | `${XDG_DATA_HOME:-~/.local/share}/tool-manager/` | `%LOCALAPPDATA%\ToolManager\` |
| CLI shims | `~/.local/bin/` | `%LOCALAPPDATA%\ToolManager\bin\` |
| Desktop / Start Menu shortcuts | `${XDG_DATA_HOME:-~/.local/share}/applications/toolmgr-<id>.desktop` | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\ToolManager\<id>.lnk` |
| Rotating Companion logs (tokens redacted) | `${XDG_DATA_HOME:-~/.local/share}/extmanager/host.log` | `%LOCALAPPDATA%\ExtManager\host.log` |
| Chrome policy target | `/etc/opt/chrome/policies/managed/ext_manager.json` (or `/etc/chromium/...`) | `HKLM\Software\Policies\Google\Chrome\ExtensionInstallForcelist` |

Reload browser policies anytime at `chrome://policy`.

---

## Important Platform Caveats

> [!WARNING]
> **Windows off-store Chrome `ExtensionInstallForcelist` restriction:**
> On Windows (and macOS), Google Chrome **only** honours `ExtensionInstallForcelist` entries pointing to non-Web-Store `update.xml` URLs on machines that are **Active Directory domain-joined**, **Azure AD / Intune MDM-enrolled**, or **Chrome Enterprise Core (CBCM) enrolled**. On unmanaged Windows machines, self-hosted `.crx` force-install entries are ignored by Chrome.
>
> **Workaround:** Publish internal extensions as **Unlisted on the Chrome Web Store** and set `update_xml_url` to `https://clients2.google.com/service/update2/crx`. Unlisted CWS entries work on **all** Windows devices.

> [!IMPORTANT]
> **Linux AppImages on Ubuntu 22.04+ / 24.04+ (FUSE 2 & AppArmor):**
> - **Missing FUSE 2 (`libfuse2` / `libfuse2t64`):** The Companion automatically detects missing `libfuse.so.2` and launches `.AppImage` tools with `APPIMAGE_EXTRACT_AND_RUN=1` — no extra package required.
> - **Ubuntu 24.04+ AppArmor unprivileged user namespace restriction:** Electron-based AppImages crash on Ubuntu 24.04+ because AppArmor blocks unprivileged user namespaces by default. ExtManager **never** passes `--no-sandbox` automatically, as disabling the Chromium sandbox weakens security. Instead, install a scoped AppArmor profile for the trusted AppImage path:
>   ```text
>   # /etc/apparmor.d/toolmgr-myapp
>   abi <abi/4.0>,
>   include <tunables/global>
>
>   profile toolmgr-myapp /home/*/.local/share/tool-manager/apps/myapp/*/MyApp.AppImage flags=(unconfined) {
>     userns,
>   }
>   ```
>   Load it with `sudo apparmor_parser -r /etc/apparmor.d/toolmgr-myapp`.

> [!NOTE]
> **Linux Chrome variants (Snap / Flatpak):**
> Snap- and Flatpak-packaged Chrome/Chromium ignore system policy files in `/etc/opt/chrome/policies/managed/` and `/etc/chromium/policies/managed/`. The Companion detects Snap/Flatpak installs and reports the variant in the extension's **Diagnostics** drawer. Use the official `.deb` / `.rpm` Chrome or native Chromium package if you rely on managed extension policies.

> [!NOTE]
> **Windows PowerShell Mark-of-the-Web (MOTW) & SmartScreen:**
> Downloaded `.ps1` scripts carry a `Zone.Identifier` Mark-of-the-Web stream and are blocked by the default `RemoteSigned` execution policy. Run `Unblock-File .\companion\install_windows.ps1` and invoke with `powershell -NoProfile -ExecutionPolicy Bypass -File ...`. Packaging the Companion with PyInstaller + Authenticode signing (e.g., Azure Trusted Signing) is an optional enhancement; note that unsigned one-file PyInstaller binaries often trigger Defender false positives and SmartScreen/Smart App Control warnings on Windows 11.

---

## Tool-Scoped Secrets Integration

Administrators can mark secrets in the **Secrets** tab as **Tool-readable** (`tool_readable = 1`) and scope them to a specific utility app ID (or `global`). When a user launches an authorized utility app from the Extension, the Extension requests a short-lived token (`POST /api/items/:id/tool-token`) and passes it to the Companion, which injects two environment variables into the launched process (only if `api_base_url` matches the Companion's configured `--api-base-url` / `-ApiBaseUrl`):

- `TOOLMGR_API` — e.g. `https://ext-manager.example.workers.dev`
- `TOOLMGR_TOKEN` — opaque `tt_...` bearer token (10-minute TTL, max **30** fetches, bound to user + item, HMAC-hashed in D1)

Your utility app fetches its secrets with `GET $TOOLMGR_API/api/tool/secrets` (every fetch is audited as `secret.tool_fetch`; session cookies are rejected on this endpoint):

```bash
curl -sSf -H "Authorization: Bearer $TOOLMGR_TOKEN" "$TOOLMGR_API/api/tool/secrets"
```

```python
import json, os, urllib.request

api = os.environ["TOOLMGR_API"]
token = os.environ["TOOLMGR_TOKEN"]
req = urllib.request.Request(
    f"{api}/api/tool/secrets",
    headers={"Authorization": f"Bearer {token}"},
)
with urllib.request.urlopen(req, timeout=10) as resp:
    data = json.load(resp)  # {"item_id": "...", "secrets": [{"name", "scope", "value"}]}
secrets = {s["name"]: s["value"] for s in data["secrets"]}
```

---

## Dual-Mode Web Portal Fallback

Users do **not** need the Chrome extension or Companion app to install approved tools:
1. Navigate to `https://<your-worker>/` and sign in with Google.
2. Non-admin users land directly in the **Catalog** view showing every item they are permitted to access (`team` or explicitly `granted`).
3. For each utility app artifact, users can download the file directly, copy the exact OS verification command (`Get-FileHash -Algorithm SHA256` on PowerShell or `sha256sum` on Linux), or copy the pinned package-manager command (`winget`, `flatpak`, `apt`).
4. Administrators see the same **Catalog** tab plus **Items**, **Access Control**, **Secrets**, **Companion Releases**, and **Audit Logs**.

---

## Testing & Verification

Run type-checking and all test suites from the repository root:

```bash
# Type-check all JS/TS packages (shared, backend, admin-web, extension)
pnpm -r typecheck

# Run individual test suites
pnpm --filter @extmanager/backend test
pnpm --filter @extmanager/admin-web test
pnpm --filter @extmanager/extension test

# Or run all JS/TS tests together
pnpm test

# Companion Python stdlib unit tests (Ed25519 RFC 8032 vectors, tickets, downloader, extractor, helper, host)
python3 -m unittest discover -s companion/tests -t companion -v
```
