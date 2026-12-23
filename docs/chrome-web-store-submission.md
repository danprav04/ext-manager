# Chrome Web Store Submission & Compliance Pack

This guide contains ready-to-paste copy, permission justifications, privacy checklist selections, reviewer test instructions, and pre-submission checks for publishing **Team Tool & Extension Catalog** (`extension/`) to the Chrome Web Store (CWS).

> [!IMPORTANT]
> **Recommended Visibility:** Publish as **Unlisted** or **Private (Google Workspace domain)**.
> The extension targets internal teams connecting to their own self-hosted ExtManager Worker instance. Keeping it Unlisted or Private avoids confusing public users while remaining installable (and force-installable on unmanaged Windows via `https://clients2.google.com/service/update2/crx`).

> [!NOTE]
> **Minimum Functionality Policy Context (2026 CWS Policy Update):**
> Chrome Web Store policy prohibits extensions whose *single purpose* is solely installing or launching another app or extension. **Team Tool & Extension Catalog** is deliberately built and framed as an **internal software catalog and local status dashboard**: even without the optional Companion app installed, users can sign in, browse approved team software, read release descriptions, inspect local extension/app status (`Installed`, `Update available`, `Revoked`), copy SHA-256 checksums, and open the standalone web portal. Actual installations/updates are explicit, single-item, user-initiated **hand-offs** to a separately installed desktop Companion app that shows its own native OS consent dialog. If CWS review ever declines the listing, the **Web Portal** (`/`) provides complete functionality without the extension, and Linux managed Chrome can force-install the extension via policy.

---

## 1. Ready-to-Paste Store Listing Copy

### Extension Name (matches `manifest.json`)
```text
Team Tool & Extension Catalog
```

### Short Summary (123 / 132 chars)
```text
Browse approved team extensions and desktop tools, check local install status, and hand off verified installs to Companion.
```

*(Matches `manifest.json` `description` verbatim — 123 / 132 chars.)*

### Detailed Description
```text
Team Tool & Extension Catalog is an internal workspace utility that helps organizations keep track of approved Chrome extensions and desktop utility tools from a single popup or full-tab view.

What it does on its own (no Companion app required):
• Sign in securely with your Google account (basic openid, email, and profile scopes only) to view the software catalog approved for your team.
• Compare your browser's installed extensions against the approved catalog directly on your device to see clear status badges: Installed, Update available, Revoked — Uninstall Recommended, or Not installed.
• Inspect item versions, descriptions, platform availability, release links, and SHA-256 checksums.
• Try the full interface immediately without an account using the built-in "Explore with Sample Data" option.
• Open the companion web portal anytime for manual downloads and copyable SHA-256 verification commands.

Optional Companion app hand-off:
• For teams that install the separate open-source ExtManager Companion desktop app, the extension can forward a single, user-approved, cryptographically signed (Ed25519) request to install, update, launch, open the folder of, or remove an individual catalog item.
• Every install, update, or removal requires explicit user confirmation in both the extension's confirmation dialog and the Companion app's native OS dialog (showing item name, type, version, OS, source URL, and SHA-256 fingerprint).
• There is no bulk installation, no automatic background installation, no bundled offers, and no remote code execution.

Privacy guarantee:
• Your list of installed Chrome extensions and desktop apps never leaves your computer — status matching runs 100% locally in your browser.
• No browsing history, page contents, analytics, or advertising identifiers are collected.
• Full Privacy Policy & Google API Limited Use disclosure: https://<your-worker>/privacy
```

Replace `https://<your-worker>/privacy` with your deployed Worker origin before submitting.

---

## 2. Single Purpose Description (CWS Privacy Tab)

Paste verbatim:

```text
View your team's approved software catalog (Chrome extensions and desktop utility tools) and check their local install status on this device, with optional user-confirmed hand-off of individual items to a separately installed Companion app.
```

---

## 3. Per-Permission Justifications (CWS Privacy Tab)

Exact manifest declaration in `extension/manifest.config.ts`:
- `minimum_chrome_version`: `"116"`
- `permissions`: `["nativeMessaging", "management", "identity", "storage"]`
- `host_permissions`: `["https://<your-worker>/*"]` (single origin)
- `content_security_policy.extension_pages`: `"script-src 'self'; object-src 'none'; base-uri 'none'"`

| Permission | Ready-to-Paste Justification |
| --- | --- |
| **`nativeMessaging`** | Communicates exclusively with the separately installed, user-configured native host `com.extmanager.host` to read local utility app status, fetch host diagnostics, launch/open-folder for managed tools, and hand off an opaque server-signed ticket when the user explicitly confirms an individual install, update, removal, or Companion update. |
| **`management`** | Reads locally installed Chrome extensions strictly on-device to compare their IDs and versions against the team's approved catalog and display accurate status badges (Installed, Update available, or Revoked). The installed-extension inventory never leaves the user's device and is never transmitted to any server. |
| **`identity`** | Calls `chrome.identity.launchWebAuthFlow` to run standard Google OAuth 2.0 + PKCE sign-in through the organization's configured backend origin, obtaining a revocable session bearer token without handling passwords or long-lived refresh tokens. |
| **`storage`** | Uses `chrome.storage.local` to store the user's session bearer token and cache the last fetched catalog metadata for offline status badges, and `chrome.storage.session` to track an in-flight Companion operation so progress survives closing and reopening the popup. |
| **Host permission: `https://<your-worker>/*`** | Single-origin API permission required to authenticate with the organization's ExtManager backend, fetch the user's approved catalog metadata, request short-lived Ed25519-signed install/update tickets, check Companion release info, and obtain short-lived tool-scoped tokens on launch. No access is requested for any other website. |

### Permissions Explicitly NOT Requested
- No `externally_connectable` (no external web pages or extensions can message this extension)
- No `tabs`, `activeTab`, `history`, or `bookmarks`
- No `content_scripts`, `scripting`, or `<all_urls>`
- No `cookies`, `webRequest`, or `declarativeNetRequest`
- No `alarms` (no silent background polling/installs)

---

## 4. CWS Privacy Practices & Limited Use Checklist

### Data Usage Questionnaire

Check **only** the data actually transmitted to or stored by the backend:

- **CHECK — Personally identifiable information:** Verified email address, display name, and profile avatar URL received from Google Sign-In (`openid`, `email`, `profile`). Used solely for account identity, access control, and audit logging.
- **CHECK — Authentication information:** Opaque revocable session bearer token (stored locally in `chrome.storage.local`, HMAC-SHA256 hashed server-side in D1).
- **UNCHECK —** Health information
- **UNCHECK —** Financial and payment information
- **UNCHECK —** Personal communications
- **UNCHECK —** Location
- **UNCHECK —** Web history
- **UNCHECK —** User activity
- **UNCHECK —** Website content

> **Note for reviewer notes box:** Explain clearly that although the extension requests the `management` permission, the list of installed Chrome extensions is **processed strictly on-device** to render status badges and is **never transmitted to or stored on any server**.

### Limited Use Certifications
Check all three required certifications confirming that the extension:
1. Does **not** sell or transfer user data to third parties (outside approved use cases).
2. Does **not** use or transfer user data for purposes unrelated to its single purpose.
3. Does **not** use or transfer user data to determine creditworthiness or for lending purposes.

### Privacy Policy URL
Enter:
```text
https://<your-worker>/privacy
```

`admin-web/public/privacy.html` already includes the exact verbatim Chrome Web Store Limited Use disclosure sentence:
> "The use of information received from Google APIs will adhere to the Chrome Web Store User Data Policy, including the Limited Use requirements."

It also documents data collection, on-device extension inventory processing, AES-GCM vault handling, cookie/storage lifetimes, zero third-party sharing, retention/deletion, and contact info. In addition, the extension displays a prominent **"What data this extension uses"** disclosure card directly on the sign-in screen (`extension/src/components/LoginView.tsx`) **before** the user initiates Google sign-in, with a link to the Privacy Policy.

---

## 5. Step-by-Step Reviewer Testing Guide

Copy and adapt this text into the **"Instructions for reviewer"** field in the CWS Developer Dashboard:

```text
Testing without credentials (built-in Sample Data mode):
1. Click the "Team Tool & Extension Catalog" toolbar icon.
2. On the sign-in screen, review the "What data this extension uses" privacy notice and optional "Read Privacy Policy" link.
3. Click "Explore with Sample Data".
   - Note: This button is visible to ALL users and uses the exact same catalog UI, filtering, status-badge merge logic, and confirmation dialog code paths with bundled read-only sample data (extension/src/lib/demoData.ts). It does NOT make network requests or change behavior for reviewers.
4. Inspect the unified catalog of sample Chrome extensions and desktop utility tools, including Installed, Update available, Revoked, and Not installed badges.
5. Click the full-tab icon or "Diagnostics" panel to inspect the Companion detection view.
6. Click an install/update button (e.g., "Install with Companion…") to verify the explicit confirmation dialog showing item name, type, version, OS, source URL, and SHA-256 fingerprint. In Sample Data mode (and whenever the separate Companion app is not installed), no installation is attempted and the dialog clearly states that the optional Companion app is required.

Optional Google Sign-In testing:
- If testing authenticated mode, click "Sign in with Google" and sign in with the provided test account: <reviewer-test-email@example.com> (granting only openid, email, and profile).
- Note: Actual OS-level installs require installing the separate open-source ExtManager Companion desktop app (instructions at <repo-url>), which also displays its own native OS confirmation prompt before downloading or modifying anything.
```

*(If you provide a dedicated Google test account, ensure it is granted access to at least one non-destructive sample catalog item and never has `admin` role or real production secrets.)*

---

## 6. Pre-Submission Verification Checklist

Run every check before zipping and uploading `extension/dist`:

1. **Build the production bundle** (with your deployed Worker origin and pinned RSA public key):
   ```bash
   VITE_API_BASE_URL=https://<your-worker> \
   VITE_COMPANION_RELEASES_URL=https://github.com/<your-org>/<your-repo>/releases \
   EXTENSION_PUBLIC_KEY=<base64-der-pubkey> \
   pnpm --filter @extmanager/extension build
   ```

2. **Inspect `extension/dist/manifest.json`:**
   ```bash
   cat extension/dist/manifest.json
   ```
   Confirm:
   - `"manifest_version": 3`
   - `"name": "Team Tool & Extension Catalog"`
   - `"minimum_chrome_version": "116"`
   - `"permissions"` is strictly `["nativeMessaging", "management", "identity", "storage"]`
   - `"host_permissions"` has strictly `["https://<your-worker>/*"]` (no `http://localhost`, no wildcards)
   - `"content_security_policy.extension_pages"` is `"script-src 'self'; object-src 'none'; base-uri 'none'"`
   - No `"externally_connectable"`, no `"content_scripts"`, no `"alarms"`, no `"tabs"`

3. **Confirm zero remote code, zero `eval`, zero source maps, and readable (minified, not obfuscated) bundle:**
   ```bash
   # Should return zero matches:
   find extension/dist -name '*.map'
   rg -n "eval\(|new Function|chrome-extension://.*eval|document\.write" extension/dist/ || echo "OK: no dynamic code execution"
   ```
   Verify all `<script>` tags inside `extension/dist/popup.html` and `extension/dist/catalog.html` point only to local `./assets/*.js` files.

4. **Confirm public `/privacy` page is live and unauthenticated:**
   ```bash
   curl -sSI https://<your-worker>/privacy | head -n 5
   curl -sS https://<your-worker>/privacy | grep -F "The use of information received from Google APIs will adhere to the Chrome Web Store User Data Policy, including the Limited Use requirements."
   ```
   Must return HTTP `200` with the exact Limited Use sentence and CSP headers.

5. **Run extension typecheck and unit tests:**
   ```bash
   pnpm --filter @extmanager/extension typecheck
   pnpm --filter @extmanager/extension test
   ```

6. **Verify store assets & packaging:**
   - Icons present at `16`, `32`, `48`, `128` px (`extension/dist/icons/icon-*.png`).
   - Upload a zip containing the **contents of `extension/dist/`** only — **never** include `extension/keys/extension-key.pem`, `.env`, or source maps.
   - Verify support email and homepage URL are populated in the CWS Developer Dashboard.
