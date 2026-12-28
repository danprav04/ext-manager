---
name: register-extension-d1
description: >-
  Registers a new Chrome extension or updates an existing Chrome extension in
  ExtManager (tools.danprav.me) directly via global Wrangler D1, including
  setting up CRX3 signing/release workflows and verifying live Omaha/CRX
  endpoints. Use this skill whenever the user asks to add, upload, register,
  publish, or update a Chrome extension in ExtManager using Wrangler or D1.
---

# Register or Update a Chrome Extension in ExtManager via Wrangler D1

Use this runbook to publish a self-hosted Chrome MV3 extension via GitHub Releases (signed CRX3) and register or update it directly in ExtManager's remote Cloudflare D1 database (`ext-manager-db`) using **global Wrangler**, without needing an interactive browser session.

## Key Identifiers

| Field | Value |
| --- | --- |
| Portal URL | `https://tools.danprav.me` |
| ExtManager D1 Database | `ext-manager-db` (`fb209857-1d82-461d-9159-df9fac5078d3`) |
| ExtManager Backend Dir | `C:\Users\Daniel\Documents\GitHub\ext-manager\backend` |
| Admin Actor Email | `daniprav@gmail.com` |
| Signing Key Backup Dir | `C:\Users\Daniel\.extmanager-keys\<repo>.pem` (gitignored, never commit) |
| Live Omaha Feed | `https://tools.danprav.me/api/extensions/update.xml` |
| Live CRX Endpoint | `https://tools.danprav.me/api/extensions/crx/<EXTENSION_ID>.crx` |

---

## Wrangler Gotchas (Important)

- **Always use the global `wrangler` binary** (`C:\Users\Daniel\AppData\Roaming\npm\wrangler.ps1`, e.g. `4.67.0`), which has `d1 (write)` access and runs cleanly on Node `22.16.0`.
- **Do NOT use `backend/node_modules/.bin/wrangler.cmd`** unless Node is upgraded to `>= 22.19.0`.
- **Do NOT rely on `npx wrangler@3`**, which rejects `assets.run_worker_first = ["/api/*", "/auth/*"]` in `backend/wrangler.toml`.
- **Ignore** the harmless warning from global Wrangler `4.67.0` about `Unexpected fields found in observability field: "redact_query_string"`.
- Verify auth before writing (if unauthenticated, ask the user to run `wrangler login`):
  ```powershell
  wrangler --version
  wrangler whoami
  ```

---

## Part 1: Prepare the Extension Repo & Publish a Signed CRX3 Release

*(Skip to Part 2 if the extension already has a published `v<VERSION>` GitHub Release with `.crx`, `.zip`, `update.xml`, and `SHA256SUMS.txt`.)*

1. **Generate or reuse a persistent RSA-2048 signing key** outside the repo (the 32-char `[a-p]{32}` Extension ID is permanently derived from this key):
   ```powershell
   $keyPath = "$env:USERPROFILE\.extmanager-keys\<repo>.pem"
   New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.extmanager-keys" | Out-Null
   if (-not (Test-Path $keyPath)) {
     & "C:\Program Files\Git\usr\bin\openssl.exe" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out $keyPath
     icacls $keyPath /inheritance:r /grant:r "${env:USERNAME}:F" | Out-Null
   }
   ```
   > **Security:** Never commit, echo, print, or paste `.pem` contents into git, logs, or chat. Add `*.pem`, `keys/`, `dist-release/`, `*.crx`, `*.zip`, `update.xml`, and `SHA256SUMS.txt` to `.gitignore`.

2. **Add CRX3 packing & release workflow** to the extension repo:
   - Copy `.github/scripts/pack-crx3.mjs` (zero-dependency CRX3 packer matching Chromium's `crx_creator.cc`).
   - Add `.github/workflows/release.yml` triggered on `push: tags: ['v*']` and `workflow_dispatch`:
     - Run the extension's test suite.
     - Stage **only** runtime extension files (`manifest.json`, `icons`, `src`, `popup`, etc. — exclude tests, scripts, `.agents/`, keys, `.env*`).
     - Patch **only** `${STAGE}/manifest.json` before zipping:
       - Set `update_url = "https://tools.danprav.me/api/extensions/update.xml"`
       - Delete `key`
       - Use 3-part semver (`X.Y.Z`)
     - Never put `${{ runner.temp }}` inside a job-level `env:` block; reference `${RUNNER_TEMP}/crx-key.pem` inside step `run:` scripts and remove it in `if: always()`.
     - Publish `<name>-<VERSION>.crx`, `<name>-<VERSION>.zip`, `update.xml`, and `SHA256SUMS.txt` to the GitHub Release (repo must be **public** so ExtManager's unauthenticated Omaha/CRX proxy can fetch release assets).

3. **Upload `CRX_PRIVATE_KEY` secret and push the release tag:**
   ```powershell
   Get-Content -Raw $keyPath | gh secret set CRX_PRIVATE_KEY --repo danprav04/<repo>
   git tag "v<VERSION>"
   git push origin "v<VERSION>"
   ```

4. **Wait for the release workflow and record the Extension ID & CRX byte size:**
   ```powershell
   $runId = gh run list --repo danprav04/<repo> --limit 1 --json databaseId --jq '.[0].databaseId'
   gh run watch $runId --repo danprav04/<repo> --exit-status
   gh release view "v<VERSION>" --repo danprav04/<repo> --json tagName,assets
   gh release download "v<VERSION>" --repo danprav04/<repo> --pattern "update.xml" --output -
   ```
   Confirm `appid` in `update.xml` is the expected 32-char Extension ID, and note the exact byte `size` of `<name>-<VERSION>.crx`.

---

## Part 2: Inspect Existing Catalog Conventions (Optional Read-Only Check)

```powershell
Push-Location "C:\Users\Daniel\Documents\GitHub\ext-manager\backend"
wrangler d1 execute ext-manager-db --remote --command "SELECT ci.id, ci.type, ci.name, ci.version, ci.is_active, ci.is_public_to_team, cm.update_xml_url, cm.crx_url FROM catalog_items ci LEFT JOIN chrome_extension_meta cm ON cm.item_id = ci.id ORDER BY ci.type, ci.name;"
Pop-Location
```

Default conventions across existing extensions:
- `is_active = 1`
- `is_public_to_team = 0` (grant per user via `item_access` or Admin UI **Access Control** unless the user asks to make it public to all team members)
- `allow_downgrade = 0`
- `icon_url = 'https://raw.githubusercontent.com/danprav04/<repo>/main/icons/icon-128.png'`
- `homepage_url = 'https://github.com/danprav04/<repo>'`
- `update_xml_url = 'https://github.com/danprav04/<repo>/releases/latest/download/update.xml'`
- `crx_url = 'https://github.com/danprav04/<repo>/releases/download/v<VERSION>/<name>-<VERSION>.crx'` (explicitly pinning `crx_url` busts the Worker's 1-hour CRX edge cache immediately without waiting for the 5-minute `update.xml` cache)

---

## Part 3: Write to Remote D1 (`ext-manager-db`)

Write SQL to a temporary file under `$env:TEMP` (never inside a repo), escape any single quotes inside strings as `''`, run with global `wrangler d1 execute --remote --file ... --yes`, and always remove the temp file in `finally`.

### Option A: Register a New Chrome Extension (`INSERT ... ON CONFLICT DO UPDATE`)

```sql
INSERT INTO catalog_items (
  id, type, name, description, version, icon_url, homepage_url,
  is_active, is_public_to_team, allow_downgrade, created_at, updated_at
)
VALUES (
  '<EXTENSION_ID>',
  'chrome_extension',
  '<NAME>',
  '<DESCRIPTION>',
  '<VERSION>',
  'https://raw.githubusercontent.com/danprav04/<repo>/main/icons/icon-128.png',
  'https://github.com/danprav04/<repo>',
  1,
  0,
  0,
  unixepoch(),
  unixepoch()
)
ON CONFLICT(id) DO UPDATE SET
  name = excluded.name,
  description = excluded.description,
  version = excluded.version,
  icon_url = excluded.icon_url,
  homepage_url = excluded.homepage_url,
  is_active = excluded.is_active,
  updated_at = unixepoch();

INSERT INTO chrome_extension_meta (item_id, update_xml_url, crx_url)
VALUES (
  '<EXTENSION_ID>',
  'https://github.com/danprav04/<repo>/releases/latest/download/update.xml',
  'https://github.com/danprav04/<repo>/releases/download/v<VERSION>/<name>-<VERSION>.crx'
)
ON CONFLICT(item_id) DO UPDATE SET
  update_xml_url = excluded.update_xml_url,
  crx_url = excluded.crx_url;

INSERT INTO audit_logs (actor_email, action, target_type, target_id, metadata_json, ip, created_at)
VALUES (
  'daniprav@gmail.com',
  'item.create',
  'item',
  '<EXTENSION_ID>',
  '{"type":"chrome_extension","name":"<NAME>","version":"<VERSION>","is_active":true,"is_public_to_team":false,"allow_downgrade":false,"source":"wrangler-d1-execute"}',
  NULL,
  unixepoch()
);
```

### Option B: Update an Existing Chrome Extension (`UPDATE`)

```sql
UPDATE catalog_items
SET version = '<VERSION>',
    updated_at = unixepoch()
WHERE id = '<EXTENSION_ID>';

UPDATE chrome_extension_meta
SET update_xml_url = 'https://github.com/danprav04/<repo>/releases/latest/download/update.xml',
    crx_url = 'https://github.com/danprav04/<repo>/releases/download/v<VERSION>/<name>-<VERSION>.crx'
WHERE item_id = '<EXTENSION_ID>';

INSERT INTO audit_logs (actor_email, action, target_type, target_id, metadata_json, ip, created_at)
VALUES (
  'daniprav@gmail.com',
  'item.update',
  'item',
  '<EXTENSION_ID>',
  '{"changed_fields":["version","crx_url"],"version":"<VERSION>","source":"wrangler-d1-execute"}',
  NULL,
  unixepoch()
);
```

### Execute the SQL File

```powershell
$sql = "$env:TEMP\extmanager-<repo>-<VERSION>.sql"
# (Write SQL above to $sql with UTF-8 encoding)
Push-Location "C:\Users\Daniel\Documents\GitHub\ext-manager\backend"
try {
  wrangler d1 execute ext-manager-db --remote --file $sql --yes
} finally {
  Pop-Location
  Remove-Item $sql -ErrorAction SilentlyContinue
}
```

---

## Part 4: Verify Live Endpoints

Confirm both endpoints reflect the new entry/version:

```powershell
curl.exe -fsSL "https://tools.danprav.me/api/extensions/update.xml"
curl.exe -sI "https://tools.danprav.me/api/extensions/crx/<EXTENSION_ID>.crx" | Select-Object -First 15
```

Expected:
1. `update.xml` contains `<app appid='<EXTENSION_ID>'>` with `version='<VERSION>'`.
2. `/api/extensions/crx/<EXTENSION_ID>.crx` returns `HTTP/1.1 200 OK`, `Content-Type: application/x-chrome-extension`, and `Content-Length` equal to the GitHub Release `.crx` asset byte size.

---

## Part 5: Chrome Policy Allowlist Sync Requirement

Direct D1 SQL bypasses the Worker's `tryAutoSyncChromePolicy()` hook:

- **New extension, re-activation (`is_active: 0 -> 1`), or deletion:** **Required** — remind the user to open `https://tools.danprav.me` → **Chrome Policy** tab → click **Sync Allowlist Now** once (otherwise Windows Chrome's `InstallVerifier` disables/greys out off-store extensions not in Cloud Allowlist). Also reload `chrome://policy` or restart Chrome if needed.
- **Version / `crx_url` update on an already-synced active extension:** **Not required** — Chrome polls `/api/extensions/update.xml` automatically, or users can click **Update in Chrome** in the ExtManager popup.
