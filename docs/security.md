# Security Architecture & Threat Model

This document describes ExtManager's trust boundaries, STRIDE threat matrix, Ed25519 ticket specification, signing key rotation runbook, audit logging reference, and residual risks.

---

## 1. Trust Boundaries

```mermaid
flowchart LR
  subgraph TB1["TB1: Browser / MV3 Extension"]
    EXT["Extension UI + SW<br/>(untrusted for policy authority)"]
    WEB["Web Portal / Admin SPA<br/>(same-origin, CSP connect-src 'self')"]
  end

  subgraph TB2["TB2: Cloudflare Edge"]
    WRK["Cloudflare Worker<br/>(Authz, Vault, Ticket Signer)"]
    D1[("D1 Database<br/>(hashed tokens, ciphertexts, logs)")]
  end

  subgraph TB3["TB3: User Space (OS)"]
    HOST["Companion Host<br/>(com.extmanager.host)"]
    UI["Native Consent Dialog<br/>(MessageBoxW / zenity / kdialog / tk)"]
    APPS["Managed Apps Dir<br/>(installed_apps.json)"]
  end

  subgraph TB4["TB4: Privileged Space (root / Admin)"]
    HLP["policy_helper.py<br/>(config.json + signing_keys + used_jtis.json)"]
    POL["Chrome Policy /<br/>/opt/extmanager / %ProgramFiles%"]
  end

  subgraph TB5["TB5: External Origins"]
    GOOG["Google OAuth / JWKS"]
    CDN["Allowlisted Artifact Hosts<br/>(GitHub Releases / R2 / CWS)"]
  end

  EXT -->|"Bearer + PKCE"| WRK
  WEB -->|"em_session + X-EM-CSRF"| WRK
  WRK <--> D1
  WRK <--> GOOG
  WRK -->|"Importer (allowlisted hops)"| CDN
  EXT -->|"connectNative (opaque ticket)"| HOST
  HOST --> UI
  HOST -->|"HTTPS + per-hop allowlist + SHA-256"| CDN
  HOST --> APPS
  HOST -->|"stdin (Linux) / req file (Win)"| HLP
  HLP --> POL
```

**Core design invariants:**
- **Never trust the client or the extension host alone.** Both the user-space Companion host and the privileged `policy_helper.py` independently re-verify Ed25519 ticket signatures, expiration, platform audience, replay cache, and field allowlists against the root/admin-owned `config.json`.
- **Fail closed.** Missing consent UI → `CONSENT_UI_UNAVAILABLE`; unknown signing key → `SIGNATURE_INVALID`; missing/mismatched SHA-256 → `HASH_MISMATCH`; invalid redirect hop → `REDIRECT_BLOCKED`; unsafe archive entry → `ARCHIVE_UNSAFE`.
- **Zero shell interpretation.** All subprocess invocations pass explicit argv arrays with `shell=False`. No catalog field anywhere accepts a command string.
- **Strict shared & mirrored validation.** Rules in `shared/src/validation.ts` are strictly mirrored in `companion/extmanager/validation.py` (rejecting control characters, whitespace, `;`, `\`, `#`, userinfo, non-443 ports, IP literals, and raw/encoded path traversal).
- **Fixed-target protocol handler (`extmanager://install-manager`).** The custom URI scheme accepts zero query parameters or dynamic targets; any extra arguments or path suffixes are rejected. It reads the pinned Manager Extension ID and `update.xml` URL solely from root/admin-owned `config.json`, prompts the user with a native OS confirmation dialog, and delegates to the constrained `install_manager` privileged helper operation.

---

## 2. STRIDE Threat Matrix

| Threat / Category | Component | Attack Vector | Implemented Mitigation |
| --- | --- | --- | --- |
| **Spoofing** (OAuth / Login) | Backend `auth.ts`, `google.ts` | Forged OAuth callback, CSRF login fixation, intercepted extension code, spoofed ID token, unverified email | State & nonce are 32-byte random values stored hashed (`sha256Hex`) in `oauth_states` (10-min TTL) and consumed atomically via `DELETE ... RETURNING`. Web OAuth binds `state_hash` to an `HttpOnly; Secure; SameSite=Lax; Path=/auth/callback` cookie (`em_oauth_state`) checked in constant time before consuming state. S256 PKCE used both with Google and for the extension handoff (`auth_handoffs`, 60-sec TTL, atomic consumption, constant-time `timingSafeEqual`). ID tokens pinned to `RS256`, Google JWKS, `issuer`, `audience = GOOGLE_CLIENT_ID`, `nonce`, and `email_verified === true`. |
| **Spoofing / Unauthorized Access** (Open Google Sign-In) | Backend `approved.ts`, `auth.ts`, `me.ts`, `admin-users.ts`, `tool-secrets.ts`; `admin-web/App.tsx`; `extension/App.tsx` | Uninvited Google account signs in and views team-wide catalog items, companion downloads, or mints signed tickets | Fail-closed **admin approval gate**: every new non-`ADMIN_EMAIL` Google account is created with `approval_status = 'pending'`. All `/api/items*`, `/api/companion*`, and `/api/admin/*` endpoints enforce `requireApproved` (`403 ACCOUNT_PENDING`), `GET /api/tool/secrets` re-verifies live `users.approval_status === 'approved'`, and `GET /api/me` redacts server `config` and `approved_by` for pending users. Both `admin-web` (which also removes unauthenticated companion/extension dialogs and lazy-loads portal/admin chunks) and `extension` render only a minimal waiting-for-approval screen until an admin approves the account with step-up re-auth (`PATCH /api/admin/users/:email/approval`). Revoking approval atomically invalidates all `sessions`, `tool_tokens`, and `auth_handoffs`. |
| **Spoofing / CSRF** (Sessions) | Backend `session.ts`, `csrf.ts`, `cors.ts` | Cross-site request forgery against cookie-authenticated admin endpoints; stolen D1 dump leaking tokens | Web cookie `em_session` is `HttpOnly; Secure; SameSite=Lax` (8h sliding >5 min). Cookie-authenticated non-GET/HEAD/OPTIONS requests require **both** exact `Origin === ADMIN_WEB_ORIGIN` **and** `X-EM-CSRF: 1`. Extension uses `Bearer` tokens (7d sliding >5 min; CORS `allowCredentials: false`). All session & tool tokens are stored as `HMAC-SHA256(JWT_SECRET, token)` in D1 — raw tokens are never persisted. |
| **Spoofing / Tampering** (Unsigned install descriptor) | Extension → Companion | Compromised extension UI tries to force-install an arbitrary allowlisted extension or swap download URL / SHA-256 | Extension forwards only an **opaque Ed25519-signed ticket** (`SignedTicketEnvelope`). Both Companion host and elevated `policy_helper.py` verify signature, `exp`, `platform`, `jti`, and re-validate every field against `config.json`. |
| **Tampering** (Stolen admin session / privilege change) | Backend `reauth.ts`, `admin-items.ts`, `admin-users.ts`, `companion.ts` | Hijacked long-lived session modifies artifact URL/hash, `allow_downgrade`, Companion release, user approvals, or user roles | **Step-up re-authentication (`REAUTH_REQUIRED`, HTTP 403):** requires `now - session.auth_time <= 600s` on `PUT /api/admin/items/:id/artifacts/:platform`, `POST /api/admin/items` (when `artifacts` provided), `PUT /api/admin/items/:id` (when `update_xml_url`, `allow_downgrade`, or `artifacts` modified), `PUT /api/admin/companion-releases/:platform`, `PATCH /api/admin/users/:email/approval` (when approving), and `PATCH /api/admin/users/:email/role`. Re-auth sends `max_age=0` to Google and checks `auth_time` skew (≤300s). |
| **Tampering** (Secret ciphertext swap) | Backend `crypto.ts`, `admin-secrets.ts` | Attacker swaps `ciphertext_b64` between two secret rows in D1 | Secrets use **AES-256-GCM** with a 32-byte `MASTER_ENCRYPTION_KEY`, random 12-byte (96-bit) IV per encryption, non-extractable cached `CryptoKey`, and **AAD binding** `extmgr:v1\|${scope}\|${name}\|${id}`. Renaming or changing scope decrypts and re-encrypts under the new AAD. |
| **Tampering / SSRF** (Downloads & redirects) | Backend `admin-github.ts`, Companion `downloader.py` | Open redirect or DNS/URL trick redirects download to internal IP, HTTP downgrade, or untrusted host | HTTPS-only, default TLS verification, custom manual redirect handling (`max 5 hops`). Every hop is re-validated against allowlisted hosts (`github.com`, `raw.githubusercontent.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `*.github.io`, optional `R2_PUBLIC_HOST`). On hop 0, `ALLOWED_GITHUB_OWNERS` is strictly enforced; ownerless GitHub release CDN hosts are permitted only on redirect hops from verified GitHub origins. Rejects raw `%2e`, `..`, `\`, userinfo, and non-443 ports. Streaming SHA-256 verified with `hmac.compare_digest` before atomic `os.replace`. |
| **Tampering** (Archive extraction) | Companion `extractor.py` | Zip-slip (`../`), backslash traversal, drive prefixes, symlinks/hardlinks, device/FIFO nodes, setuid/setgid bits, zip bombs | Never calls bare `extractall()`. Custom Python 3.8+ validation rejects absolute paths, drive letters, `..`, backslashes in tar names, control chars, symlinks/hardlinks (including zip `S_IFLNK`), devices/FIFOs, and `0o6000` bits. Checks every prefix is not a symlink and `os.path.realpath` stays strictly under staging. Caps: **≤20,000 members**, **≤4 GiB** uncompressed. |
| **Tampering** (Desktop shortcuts, installers, `.deb`) | Companion `installer.py`, `consent.py` | `Exec=` injection via malicious item `Name` in `.desktop` file; `.deb` package mismatch; silent installer abuse | `.desktop` strips newlines/control chars and quotes/escapes `Exec` arguments per XDG Desktop Entry spec. Windows `.lnk` passes fields via a JSON file read by `WScript.Shell` (zero string interpolation). `.deb` runs `dpkg-deb -f <deb> Package` and requires exact match with signed `deb_package` before `pkexec apt-get install`. `winget` runs interactively (**never** `--silent`). Windows `installer` strategy writes `Zone.Identifier` (`ZoneId=3`) MOTW ADS so SmartScreen evaluates the binary. AppImages **never** auto-add `--no-sandbox`. |
| **Repudiation** | Backend `audit.ts`, Companion `host.py` | Disputed secret reveal, ticket issuance, role change, or revocation | Append-only `audit_logs` in D1 capture actor email, action, target type/ID, IP (`CF-Connecting-IP`), timestamp, and minimal structured metadata (never plaintext secrets/tokens/IVs). Companion writes rotating `host.log` with `redact_secrets()` scrubbing `tt_...` and `Bearer ...` tokens. |
| **Information Disclosure** | Backend `tool-secrets.ts`, `security-headers.ts`, `wrangler.toml` | Leaking vault secrets via cookies, logs, CORS, query strings, or browser storage; leaking installed extension inventory | `GET /api/tool/secrets` strictly accepts `Bearer tt_...` (never cookies), re-verifies live user/item access & `is_active = 1`, returns only `tool_readable = 1` secrets scoped to `item_id` or `global`, and sets `Cache-Control: no-store`. Companion injects `TOOLMGR_API` + `TOOLMGR_TOKEN` only when `apiBaseUrl` matches configured origin. Worker enforces `SECURITY_CSP` (`connect-src 'self'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, HSTS, and `redact_query_string = true`. Local extension inventory never leaves the device. |
| **Information Disclosure** (Compromised session) | Backend `admin-users.ts`, `session.ts` | Dismissed user or stolen laptop retains active sessions or tool tokens | Admins list live sessions (`GET /api/admin/users/:email/sessions`, never exposing `token_hash`), revoke a single session (`DELETE /api/admin/sessions/:id`), or revoke all (`DELETE /api/admin/users/:email/sessions`, atomically deleting `sessions`, `tool_tokens`, and setting `users.sessions_revoked_at`). Demoting or deleting an admin atomically revokes sessions and tool tokens with a `LAST_ADMIN` (HTTP 409) guard. |
| **Denial of Service** | Backend `index.ts`, `tool-secrets.ts`, `admin-github.ts`; Companion `protocol.py`, `downloader.py`, `state.py` | Oversized JSON bodies, excessive tool-token polling, giant downloads/checksums, concurrent policy races | Worker JSON body cap **64 KiB** (`413`). Tool tokens limited to **30** atomic uses per 10-min token (`429 RATE_LIMITED`). GitHub importer caps checksum files at **1 MiB** and server TOFU hashing at **512 MiB**. Companion caps inbound native messages at **256 KiB** and outbound at **1 MiB** (forced `O_BINARY`), downloads at **2 GiB**, and serializes policy/state writes via cross-process `FileLock` (`fcntl.flock` / `msvcrt.locking`, returning `BUSY` on contention). |
| **Elevation of Privilege** (Windows temp dir LPE) | Companion `policy_helper.py` | Same-user process plants junction/symlink in temp dir so elevated UAC helper overwrites arbitrary file with `result.json` | **Exit-code-only contract on Windows:** `policy_helper.py` **never** writes `result.json` or any file into user-writable directories. Outcomes return strictly via process exit code (`0` = ok changed, `2` = ok unchanged, `10..32` = mapped `NativeErrorCode`). Request JSON is read once via `lstat` (no symlink), size-capped, and parsed strictly (rejecting duplicate keys and `NaN`/`Infinity`). |
| **Elevation of Privilege** (Linux `pkexec`) | Companion `install_linux.sh`, `polkit/` | Generic `/usr/bin/python3` pkexec prompt or user-writable config/code tampering | Installs dedicated root-owned wrapper `/opt/extmanager/policy-helper` (`exec /usr/bin/python3 -I /opt/extmanager/policy_helper.py "$@"`) bound to Polkit action `com.extmanager.policy.exec` (`org.freedesktop.policykit.exec.path`). `verify_helper_integrity()` checks every directory, `.py` module, and `config.json` is root-owned (uid 0), non-symlink, and not group/world-writable. |
| **Replay / Downgrade** | Companion `tickets.py`, `installer.py`, `policy_helper.py` | Replaying an old valid ticket or forcing downgrade to a vulnerable version | Tickets expire after **600s** (verifier max TTL **900s**, max future skew **60s**). Used `jti` values are cached in `installed_apps.json` (host) and root/admin-owned `used_jtis.json` (helper, mode `0600`). Anti-rollback blocks `version < installed` unless `allow_downgrade: true` is set inside the signed ticket (admin step-up auth required). Companion self-update requires strictly newer semver. |

---

## 3. Ed25519 Signed Ticket Specification

### Envelope Format (`SignedTicketEnvelope`)

```json
{
  "payload_b64": "<unpadded base64url of UTF-8 JSON payload>",
  "sig_b64": "<unpadded base64url of 64-byte Ed25519 signature>",
  "kid": "k20261223"
}
```

- **Signed bytes (domain-separated):** UTF-8 / ASCII bytes of `"extmgr-ticket-v1\n" + payload_b64`. Signing the raw `payload_b64` string eliminates JSON canonicalization bugs across TypeScript and Python.
- **Worker signer (`backend/src/lib/signing.ts`):** Web Crypto `Ed25519` (with automatic fallback to `NODE-ED25519`). Private key stored as base64 PKCS#8 DER in `SIGNING_PRIVATE_KEY`; non-extractable `CryptoKey` cached per isolate by SHA-256 fingerprint.
- **Companion verifier (`companion/extmanager/ed25519.py` + `tickets.py`):** Vendored pure-Python RFC 8032 verify-only implementation (no external dependencies), validated against RFC 8032 §7.1 test vectors.
- **Lifetime & skew:** Backend issues `exp = iat + 600` (10 minutes). Verifier rejects `iat > now + 60`, `exp <= iat`, `exp - iat > 900`, or `exp <= now`.

### Payload Kinds

1. **`kind: "item"`** (issued by `POST /api/items/:id/install-ticket`):
   - Common fields: `v: 1`, `kid`, `jti` (UUID v4), `iat`, `exp`, `sub` (lowercased user email), `op` (`"install" | "update" | "uninstall"`), `platform` (`win-x64 | win-arm64 | linux-x64 | linux-arm64`), `allow_downgrade` (boolean), `item: { id, type, name, version }`.
   - When `item.type === "chrome_extension"`: includes `chrome: { update_xml_url }` (must **not** contain `artifact`).
   - When `item.type === "utility_app"`: includes `artifact` descriptor for `install`/`update` (must **not** contain `chrome`).
2. **`kind: "companion_update"`** (issued by `POST /api/companion/update-ticket`):
   - Fields: `v: 1`, `kid`, `jti`, `iat`, `exp`, `sub`, `platform`, `version`, `url`, `sha256`, `size_bytes`.
   - `url` must pass `isAllowedDownloadUrl(..., allowCwsUpdateUrl=false)`.

Note: Uninstalling a **revoked** item (present in local `installed_apps.json` or Chrome policy but removed/deactivated in the catalog) does not require a server ticket — the helper's `uninstall_revoked` action only removes an existing matching extension entry.

---

## 4. Signing Key Rotation Runbook

Companion `config.json` stores a **keyring map** (`"signing_keys": { "<kid>": "<base64-32-byte-raw-pubkey>" }`) so signing keys can rotate with zero downtime without ever trusting the network for public keys:

1. **Generate a new keypair:**
   ```bash
   node backend/scripts/gen-signing-key.mjs
   ```
   Save the new `SIGNING_KEY_ID` (e.g. `k20270115`), `SIGNING_PRIVATE_KEY`, and `COMPANION_SIGNING_PUBKEY`.
2. **Distribute the new public key alongside the existing key:**
   Re-run the Companion installer (or update root/admin-owned `config.json` via MDM/config management) with **both** keys:
   - Linux: `--signing-pubkey k20261223:<old_b64> --signing-pubkey k20270115:<new_b64>`
   - Windows: `-SigningPubkey @('k20261223:<old_b64>','k20270115:<new_b64>')`
   Wait until your fleet has received the updated keyring.
3. **Cut over the Worker:**
   - Update `SIGNING_KEY_ID` in `backend/wrangler.toml` `[vars]` to `"k20270115"`.
   - Run `pnpm --filter @extmanager/backend exec wrangler secret put SIGNING_PRIVATE_KEY` with the new PKCS#8 DER base64 private key.
   - Deploy: `pnpm deploy`.
4. **Drain in-flight tickets:**
   Wait at least **15 minutes** (`MAX_TICKET_TTL_SECONDS = 900`) so any tickets signed with the old key expire naturally.
5. **Retire the old key:**
   Remove `k20261223` from Companion `signing_keys` on the next fleet rollout/update.

**Emergency compromise:** Immediately rotate to a new key, remove the compromised `kid` from all Companion `config.json` `signing_keys` (which immediately rejects any ticket signed by that key), revoke all user sessions if account compromise is suspected, and audit `audit_logs` for unexpected `ticket.issue`, `artifact.upsert`, `companion_release.upsert`, or `user.role_change` entries.

---

## 5. Audit Logging Reference

All security-relevant backend events are persisted in D1 `audit_logs` (`actor_email`, `action`, `target_type`, `target_id`, `metadata_json`, `ip`, `created_at`). Metadata **never** contains plaintext secret values, bearer tokens, ciphertexts, or IVs.

| Category | Exact `action` values |
| --- | --- |
| **Auth & Sessions** | `auth.login`, `auth.reauth`, `auth.logout`, `user.auto_promote`, `user.role_change`, `user.approve`, `user.revoke_approval`, `user.delete`, `session.revoke`, `session.revoke_all` |
| **Catalog & Artifacts** | `item.create`, `item.update`, `item.delete`, `artifact.upsert`, `artifact.delete`, `github.import` |
| **Access Grants** | `access.grant`, `access.revoke` |
| **Tickets & Companion** | `ticket.issue`, `companion.update_ticket`, `companion_release.upsert`, `companion_release.delete` |
| **Secrets Vault** | `secret.create`, `secret.reveal`, `secret.update`, `secret.rotate`, `secret.delete`, `secret.tool_token`, `secret.tool_fetch` |

The daily scheduled Worker cron (`17 3 * * *` UTC in `backend/src/scheduled.ts`) deletes expired rows from `sessions`, `tool_tokens`, `oauth_states`, and `auth_handoffs`, and deletes `audit_logs` older than `AUDIT_RETENTION_DAYS` (default `365`).

---

## 6. Known Residual Risks & Future Hardening

- **Online Worker signing key (Decision D2):** `SIGNING_PRIVATE_KEY` resides in Cloudflare Worker Secrets so tickets can be minted on demand. Full compromise of the Cloudflare account (or an admin session with fresh re-auth) could issue signed tickets pointing to artifacts hosted on allowlisted origins. Mitigations in place: step-up re-auth, pinned `ALLOWED_GITHUB_OWNERS` / `R2_PUBLIC_HOST`, audit logs, out-of-browser native consent displaying SHA-256 & source URL, and key rotation. *Optional future hardening:* offline release-signing co-signature verified by the Companion alongside the Worker ticket.
- **Privileged installer scripts (`.deb`, `.msi`, `.exe`):** Maintainer scripts or vendor installers execute arbitrary privileged code once the user approves native consent and OS elevation (`pkexec` / UAC). Mitigations: SHA-256 verification against the signed ticket, `dpkg-deb` `Package` field match for `.deb`, interactive (never silent) install UI, and Windows MOTW (`Zone.Identifier`) for SmartScreen evaluation.
- **Windows off-store Chrome policy limits:** Chrome only enforces non-Web-Store `update.xml` force-installs on AD/Azure AD/CBCM-managed devices (use Unlisted CWS for unmanaged Windows).
- **Deferred Chrome-extension secret broker (Decision D4):** `externally_connectable` was intentionally omitted from the MV3 manifest to minimize attack surface and CWS review risk. Only utility apps receive `TOOLMGR_TOKEN` via environment variables at launch.
- **Companion Windows helper `used_jtis.json`:** `os.chmod(0o600)` is best-effort on Windows; protection relies on NTFS ACLs inherited from `%ProgramFiles%\ExtManager` (admin-only write).
