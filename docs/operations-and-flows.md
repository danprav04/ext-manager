# ExtManager Operations & Day-to-Day Flows

This guide documents the verified end-to-end operational flows for **ExtManager** using **Cloud Allowlist + CWS-Style Instant Click-to-Install** (Architecture 1) on Windows and Linux.

---

## 1. How It Works (Short Version)

- **Chrome Extensions on Windows** install directly from `https://tools.danprav.me` in **under 1 second** with **zero UAC prompts**, **zero Developer Mode**, and **no per-extension manual Admin Console steps**:
  - One-time enrollment puts Windows Chrome into free **Chrome Enterprise Core (CBCM)** (`CloudManagementEnrollmentToken`).
  - ExtManager's Cloudflare Worker syncs `AppExtensionInstallSources` (`https://tools.danprav.me/*`, `chrome-extension://<MANAGER_ID>/*`) plus `chrome.users.apps.InstallType = ALLOWED` and `chrome.users.apps.AppInstallationUrl = https://tools.danprav.me/api/extensions/update.xml` to your target Org Unit via the **Chrome Policy API**.
  - Clicking **Install in Chrome** navigates same-origin (with `Referrer-Policy: same-origin`) to `/api/extensions/crx/<id>.crx`, which streams the signed CRX3 with `Content-Type: application/x-chrome-extension` and triggers Chrome's native **"Add extension?"** prompt.
  - Installed extensions survive restarts (exempt from Windows `InstallVerifier`), auto-update from `https://tools.danprav.me/api/extensions/update.xml`, toggle silently via `chrome.management.setEnabled()`, and uninstall natively.
- **What the Companion App Still Does:**
  1. Writes `CloudManagementEnrollmentToken` once on Windows (with a safeguard so it **never** overwrites or deletes another organization's enrollment token).
  2. Installs, updates, launches, and manages **desktop utility apps** (e.g., `Workplace Saver`) using Ed25519-signed tickets and SHA-256 verification.
  3. Delivers short-lived tool-scoped config secrets from the encrypted D1 vault to desktop apps.
  4. Provides local `/etc/opt/chrome/policies/managed/` policy fallback on Linux.

*(Once Windows Chrome is enrolled, Companion is not involved in installing, updating, toggling, or uninstalling Chrome extensions.)*

---

## 2. One-Time Admin Setup (Chrome Enterprise Core + Chrome Policy API)

You do this **once** for your entire organization — never per extension or per user.

1. **Chrome Enterprise Core (CBCM, \$0):**
   - Create an Organizational Unit (e.g. `/ExtManager`) in Google Admin Console (`admin.google.com`).
   - Store the OU's enrollment token **only** as the GitHub Actions secret `CBCM_ENROLLMENT_TOKEN` in `ext-manager` (never commit it).
   - *(Optional)* Add the Manager extension (`afodnennijlgmgbbjfmcbhhgcpcdjmlk`) with custom URL `https://github.com/danprav04/ext-manager/releases/latest/download/update.xml` as **Force install** in `/ExtManager` — or let users click **Install Manager Extension → Install in Chrome** directly on the website.
2. **Google Cloud Project & APIs** (signed in as your Google Admin, e.g. `contact@danprav.me`):
   - Create or select a project (e.g. `extmanager-chrome-policy`).
   - Enable **Chrome Policy API** (`chromepolicy.googleapis.com`) and **Admin SDK API** (optional, enables the Org Unit dropdown).
   - Under **Google Auth Platform → Audience**:
     - Select **Internal** if your domain organization is available (refresh tokens never expire; no app verification).
     - Otherwise select **External**, leave in **Testing**, and add your Google Admin email under **Test users**. *(Already-synced extensions keep working indefinitely; you only need to click **Reconnect Google Admin** when publishing/modifying catalog policies more than 7 days later.)*
   - Under **Clients → Create client → Web application**, add Authorized redirect URI:
     ```text
     https://tools.danprav.me/auth/chrome-policy/callback
     ```
3. **Worker Secrets:**
   - Upload `GOOGLE_ADMIN_CLIENT_ID` and `GOOGLE_ADMIN_CLIENT_SECRET` via `wrangler secret put` (never commit them).
   - *(No Service Account or Domain-Wide Delegation is required.)*
4. **Portal Login OAuth Client (`GOOGLE_CLIENT_ID`):**
   - Keep **Google Auth Platform → Audience** set to **In production (Published)** so any external Google account can sign in without adding them to GCP Test Users (portal login only requests `openid email profile`).
5. **Connect Once in ExtManager:**
   - Sign in to `https://tools.danprav.me` with your ExtManager admin account.
   - Open the **Chrome Policy** tab → click **Connect Google Admin** → authorize as your Google Admin account (e.g. `contact@danprav.me`).
   - Select your target Organizational Unit (e.g. `/ExtManager`), keep **Auto-sync** enabled, click **Save Configuration**, then click **Sync Allowlist Now**.

---

## 3. Onboarding a New User (`role: user`) for 1-Click Installs

### Admin Side (~15 seconds per user)
1. Open `https://tools.danprav.me` → **Access Control** tab.
2. Enter the user's Google email (pre-provisioning works even if they have never signed in).
3. Select the exact extensions and/or desktop utility apps they should see and click **Grant Access**.
   - Alternatively, toggle **Public to all team members** ON in **Items** for any item every signed-in user should see automatically.
4. Keep their role as `user` — they will only see the **Catalog** tab and the items you allowed.

### End-User Side (~1 minute, one time)
1. Send them `https://tools.danprav.me` (or the latest Windows installer `ExtManager-Companion-Setup-<ver>-win-x64.exe`; on Linux send the `.deb` or `.run` installer).
2. They double-click the installer → **Next → Install → Finish** (leaving the local `ExtensionInstallForcelist` fallback checkbox unchecked on Windows).
   - *Be transparent:* Chrome's 3-dot menu will display **"Managed by your organization"**.
   - *Personal Gmail works:* Users do **not** need a company email or Workspace account, and you do **not** have to add them in Google Admin Console.
   - *Work-laptop safeguard:* Starting with Companion `v2.3.2` (`v2.4.1`), if Chrome is already enrolled in another company's `CloudManagementEnrollmentToken`, the installer leaves that token untouched and shows an informational notice (desktop utility apps still work). On uninstall, it removes the enrollment token **only** if it matches yours.
3. They restart Chrome once (`chrome://restart`). Within ~10–15 seconds, Chrome pulls the `/ExtManager` Cloud Policy automatically.
4. They open `https://tools.danprav.me` (or the **ExtManager** toolbar icon) and sign in with their own Google account.
5. **Done — 1-click forever:**
   - Click **Install in Chrome** → **Add extension** for the Manager extension (if not already auto-installed) and any granted extensions.
   - Future catalog grants appear automatically; revoking access in **Access Control** hides the item from their catalog; deactivating/deleting an extension in **Items** automatically removes it from Chrome Cloud Policy (`batchInherit`).

> **Note:** On Windows, a browser/machine can only hold one machine-level `CloudManagementEnrollmentToken` at a time. Avoid enrolling corporate/employer-managed laptops.

---

## 4. Adding a New Chrome Extension

1. **In the extension's GitHub repo:**
   - Add `.github/scripts/pack-crx3.mjs` (zero-dependency CRX3 packer) and `.github/workflows/release.yml` (triggers on `push: tags: ['v*']` and `workflow_dispatch`).
   - Stage **only** runtime extension files (exclude `native-host/`, `tests/`, `*.zip`, `*.pem`, `.env*`, docs).
   - Patch **only** the staged `${STAGE}/manifest.json` right before zipping:
     - Set `update_url = "https://tools.danprav.me/api/extensions/update.xml"`
     - Delete `key` (prevents CRX3 key mismatch if a dev key is checked in)
     - Normalize 2-part versions (e.g. `1.1` → `1.1.0`) to valid semver
   - Never put `${{ runner.temp }}` inside a job-level `env:` block (GitHub Actions rejects it); reference `${RUNNER_TEMP}/crx-key.pem` inside step `run:` scripts and always remove it in `if: always()`.
   - Add a persistent RSA-2048+ PEM private key as the repo's `CRX_PRIVATE_KEY` GitHub Actions secret and **back it up offline** (the Extension ID is permanently derived from this key).
2. **Publish the first release:**
   - Push tag `v<version>` (or run **Actions → Release → Run workflow**).
   - Verify the release includes `<name>-<version>.crx`, `<name>-<version>.zip`, `update.xml`, and `SHA256SUMS.txt`.
3. **Register in ExtManager:**
   - Open `https://tools.danprav.me` → **Items** → **Add Item** → **Import from GitHub**.
   - Review the pre-filled 32-character Extension ID, version, `update_xml_url`, and optional `crx_url`.
   - Click **Save**. With **Auto-sync** enabled, ExtManager immediately pushes `InstallType = ALLOWED` + `AppInstallationUrl` + `AppExtensionInstallSources` to Chrome Cloud Policy.

---

## 5. Updating an Existing Chrome Extension

A 3-step flow — no Google Admin Console steps and no user reinstalls required.

### Step 1: Release the new version in the extension's GitHub repo
1. Bump `"version"` in `manifest.json` (use 3-part semver `X.Y.Z`, e.g. `1.0.0` → `1.1.0`).
2. Commit and push to `main`.
3. Tag and push (tag must match `v<version>`):
   ```bash
   git tag v1.1.0
   git push origin v1.1.0
   ```
   *(Or trigger **Actions → Release → Run workflow**.)*
4. Wait ~20 seconds for GitHub Actions to publish the new signed `.crx` and `update.xml`. Because `CRX_PRIVATE_KEY` stays the same, the Extension ID is unchanged and `update_url` is injected automatically.

### Step 2: Update the item in ExtManager Admin
1. Open `https://tools.danprav.me` → **Items** → click **Edit** on the extension.
2. Update:
   - **Version** → `1.1.0`
   - **CRX URL** → either paste the new versioned `.crx` URL (`.../releases/download/v1.1.0/...crx`), **or clear it** so the Worker automatically resolves the latest `.crx` from `update_xml_url` (`.../releases/latest/download/update.xml`).
3. Click **Save** *(requires recent Google sign-in if prompted)*.

Updating `version` immediately updates `/api/extensions/update.xml` and busts the 1-hour Cloudflare edge cache (the cache key in `backend/src/routes/extensions-public.ts` includes both `version` and the resolved `.crx` URL). You do **not** need to touch Google Admin Console or re-run Sync when only updating a version.

### Step 3: Users receive the update
- **Automatic:** Chrome polls `https://tools.danprav.me/api/extensions/update.xml` every few hours, detects `1.1.0 > 1.0.0`, downloads `/api/extensions/crx/<id>.crx`, and updates in place (preserving `chrome.storage`).
- **Instant:** Users open the **ExtManager** popup and click **Update in Chrome**.

---

## 6. Updating the Manager Extension Itself

1. Bump `"version"` in `extension/package.json` (e.g. `0.2.0` → `0.2.1`).
2. Commit and push to `main` in `ext-manager`.
3. Tag and push `vX.Y.Z` (e.g. `git tag v2.4.2 && git push origin v2.4.2`).
4. GitHub Actions builds the extension with the pinned public key, signs the CRX3 with `CRX_PRIVATE_KEY`, and publishes `update.xml` + `.crx` to the latest release.
5. Chrome auto-updates it directly from `https://github.com/danprav04/ext-manager/releases/latest/download/update.xml` (and new users can also install it in one click from **Install Manager Extension → Install in Chrome**).

---

## 7. Updating the Companion App

1. Bump `__version__` in `companion/extmanager/__init__.py`.
2. Update the version assertions/fallbacks in:
   - `companion/tests/test_install_manager.py`
   - `admin-web/src/components/InstallExtensionDialog.tsx`
3. Run verification tests:
   ```bash
   PYTHONPATH=companion python3 -m unittest discover -s companion/tests
   python3 -m py_compile companion/extmanager/*.py
   pnpm -r typecheck && pnpm -r test
   ```
4. Commit, tag `vX.Y.Z`, and push to trigger `release.yml` (builds Linux `.deb`/`.run`/`.tar.gz` and Windows `.exe`/`.zip` with Inno Setup 6).
5. Update D1 `companion_releases` (via **Admin → Companion Releases** or D1 API) using the **`.zip` / `.tar.gz` self-update archive** URLs, sizes, and SHA-256 hashes from `SHA256SUMS.txt` (never `.exe`/`.deb`/`.run`).
6. Rebuild/deploy `admin-web` + Worker (`pnpm build:admin && cd backend && ./node_modules/.bin/wrangler deploy`).

---

## 8. Troubleshooting & Verified Gotchas

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| Extension installs in 1 click, then is **disabled / greyed out** (*"not listed in the Chrome Web Store"*) | Extension ID is not in Google Cloud `ExtensionInstallAllowlist` (Windows `InstallVerifier`) | Open **Chrome Policy** tab → click **Sync Allowlist Now**, then reload `chrome://policy` (or restart Chrome). |
| `batchModify` returns HTTP 400: *"do not exist in Chrome Web Store and do not have a Url specified"* | Chrome Policy API requires `chrome.users.apps.AppInstallationUrl` alongside `InstallType = ALLOWED` for self-hosted extensions | Handled automatically in `backend/src/lib/chrome-policy.ts` (`syncAllowlistToChromePolicy`). |
| Manager extension doesn't auto-install & `chrome://policy` shows `[BLOCKED]` on `ExtensionInstallForcelist` (`Source: Platform`) | A stale local registry entry (higher precedence than `Cloud`) is shadowing Google Admin policy | In Admin PowerShell: `Remove-Item -Path 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist' -Recurse -Force -ErrorAction SilentlyContinue`, then `chrome://restart`. |
| Clicking **Install in Chrome** downloads a `.crx` file instead of prompting *"Add extension?"* | Missing `Referrer-Policy: same-origin` (strips `Referer`), missing `AppExtensionInstallSources` in Cloud Policy, or wrong `Content-Type` with `nosniff` | Ensure links are plain same-origin `<a href="/api/extensions/crx/<id>.crx">` (no `rel="noreferrer"` or `target="_blank"`), both Worker and `admin-web/public/_headers` emit `Referrer-Policy: same-origin`, and `/api/extensions/crx/*` serves `Content-Type: application/x-chrome-extension` with no `Content-Disposition: attachment`. |
| Intermittent HTTP `502` (*Upstream CRX download failed with HTTP 429*) | GitHub anonymous burst rate-limiting on shared Worker egress | `backend/src/routes/extensions-public.ts` caches successful CRX streams in Cloudflare `caches.default` (1 h, keyed by `version` + resolved URL) and retries once on `429`/`503`. |
| Duplicate extensions in `chrome://extensions` | Old unpacked developer copy has a different ID from the signed CRX3 copy | Remove the old unpacked copy after installing the signed ExtManager version. For native-messaging extensions (e.g. `Gemini PNG Shortcut`), re-run `native-host/install.ps1` so it trusts the signed ID. |
| Chrome Policy sync fails after >7 days | Google Cloud OAuth app is in **External (Testing)** mode | Click **Reconnect Google Admin** in the **Chrome Policy** tab (or move the OAuth project into a Workspace/Cloud Identity org with **Internal** audience). |
| GitHub Actions fails: `Unrecognized named-value: 'runner'` | `${{ runner.temp }}` used inside a job-level `env:` block | Remove it from job-level `env:` and reference `${RUNNER_TEMP}/crx-key.pem` inside step scripts instead. |

---

## 9. Security Hygiene Reminders

- **Back up signing keys off-VM** (never commit or paste in chat):
  - `extension/keys/extension-key.pem` (Manager Extension ID)
  - Per-extension `CRX_PRIVATE_KEY` PEM files (e.g. `extension/keys/*-key.pem`)
  - Worker `SIGNING_PRIVATE_KEY` (Ed25519 ticket signer; see [security.md](security.md))
- **Rotate exposed tokens promptly:**
  - If `CBCM_ENROLLMENT_TOKEN` is ever pasted/screenshotted, revoke and regenerate it in Admin Console, update the GitHub Actions secret, and cut a new installer release. (Note: any enrollment token embedded in a public installer binary is extractable by anyone who downloads the installer.)
  - Rotate `GOOGLE_CLIENT_SECRET` if ever exposed and re-upload via `wrangler secret put GOOGLE_CLIENT_SECRET`.
- **Chrome Web Store note:** Starting Aug 20, 2026, new CWS publisher accounts default to a 2-extension limit (including Private/Domain listings). Keeping ExtManager and internal tools self-hosted via CBCM preserves those slots for public extensions.
