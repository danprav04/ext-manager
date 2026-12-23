import {
  INSTALL_STRATEGIES,
  INSTALLER_KINDS,
  ITEM_TYPES,
  NATIVE_ERROR_CODES,
  NATIVE_HOST_NAME,
  PACKAGE_MANAGER_KINDS,
  PLATFORMS,
  isValidAnyItemId,
  isValidExtensionId,
  type CatalogItemType,
  type InstalledAppRecord,
  type NativeErrorCode,
  type NativePingResponse,
  type NativeProgressEvent,
  type NativeProgressStage,
  type NativeRequest,
  type NativeResponse,
  type TicketOp,
} from '@extmanager/shared';

export type NativeClientErrorCode =
  | NativeErrorCode
  | 'HOST_NOT_FOUND'
  | 'TIMEOUT'
  | 'INVALID_RESPONSE';

export const NATIVE_SHORT_TIMEOUT_MS = 8_000;
export const NATIVE_PORT_DISCONNECT_GRACE_MS = 1_500;
export const NATIVE_OP_TIMEOUT_MS = 10 * 60 * 1000; // 10 min max for large downloads + OS consent

export interface ActiveOperationState {
  reqId: string;
  opKind: 'execute' | 'uninstall_revoked' | 'self_update';
  itemId?: string;
  itemName: string;
  itemType?: CatalogItemType;
  ticketOp?: TicketOp;
  stage: NativeProgressStage | 'starting' | 'done' | 'error';
  percent?: number;
  message: string;
  status: 'running' | 'succeeded' | 'failed';
  errorCode?: NativeClientErrorCode | string;
  errorMessage?: string;
  changed?: boolean;
  requiresPolicyReload?: boolean;
  version?: string;
  updatedAt: number;
}

const NATIVE_ERROR_CODE_SET = new Set<string>(NATIVE_ERROR_CODES);
const PROGRESS_STAGES = new Set<string>([
  'verifying',
  'consent',
  'downloading',
  'hashing',
  'installing',
  'finalizing',
]);
const CONSENT_UIS = new Set<string>(['win32', 'zenity', 'kdialog', 'tkinter', 'none']);
const CHROME_VARIANTS = new Set<string>(['chrome', 'chromium', 'flatpak', 'snap', 'unknown']);
const TICKET_OP_SET = new Set<string>(['install', 'update', 'uninstall']);

export function mapNativeError(code: NativeClientErrorCode, rawMessage?: string): string {
  switch (code) {
    case 'INVALID_REQUEST':
      return 'The Companion app rejected the request format. Ensure both the extension and Companion app are up to date.';
    case 'INVALID_EXTENSION_ID':
      return 'The extension ID format is invalid and was rejected.';
    case 'INVALID_UPDATE_URL':
      return 'The extension update URL is not on the approved HTTPS host allowlist.';
    case 'INVALID_TICKET':
      return 'The signed installation ticket was malformed or incomplete. Please refresh and try again.';
    case 'SIGNATURE_INVALID':
      return 'Signature verification failed. The Companion app refused to run this request because it does not match a pinned signing key.';
    case 'TICKET_EXPIRED':
      return 'The signed installation ticket expired before it could run. Please start the action again.';
    case 'TICKET_REPLAYED':
      return 'This installation ticket has already been used and was rejected to prevent replay.';
    case 'DOWNGRADE_BLOCKED':
      return 'Downgrading to an older version is blocked unless explicitly enabled by an administrator.';
    case 'CONSENT_DENIED':
      return 'Installation or removal was cancelled in the Companion confirmation dialog.';
    case 'CONSENT_UI_UNAVAILABLE':
      return 'No native desktop confirmation dialog (zenity, kdialog, tkinter, or Win32) is available on this system. Use the Web Portal for manual installation.';
    case 'DOWNLOAD_FAILED':
      return 'The Companion app failed to download the artifact. Check your network connection or download manually from the Web Portal.';
    case 'REDIRECT_BLOCKED':
      return 'A download redirect pointed to an unapproved host or insecure protocol and was blocked.';
    case 'HASH_MISMATCH':
      return 'SHA-256 verification failed! The downloaded file did not match the signed checksum, so installation was aborted.';
    case 'ARCHIVE_UNSAFE':
      return 'The downloaded archive failed safety checks (path traversal, symlink, or size limit) and was rejected.';
    case 'ELEVATION_DENIED':
      return 'Administrator approval (UAC / polkit) was cancelled or denied. Approve the OS prompt to continue.';
    case 'ELEVATION_UNAVAILABLE':
      return 'No OS elevation helper (pkexec or UAC) is available on this system. Contact your IT administrator.';
    case 'POLICY_WRITE_FAILED':
      return 'Failed to update Chrome managed policy. Check Companion permissions and Diagnostics.';
    case 'INSTALL_FAILED': {
      const safe = rawMessage?.trim();
      return safe && safe.length <= 160
        ? `Installation failed: ${safe}`
        : 'The Companion app could not complete installation. Check Recent Companion Logs in Diagnostics.';
    }
    case 'LAUNCH_FAILED': {
      const safe = rawMessage?.trim();
      return safe && safe.length <= 160
        ? `Could not launch application: ${safe}`
        : 'The Companion app could not launch this application. Check Recent Companion Logs in Diagnostics.';
    }
    case 'NOT_INSTALLED':
      return 'This item is not currently installed in the managed directory.';
    case 'BUSY':
      return 'Another Companion operation is already in progress. Wait for it to finish and try again.';
    case 'UNSUPPORTED_PLATFORM':
      return 'Automatic installation is not supported on this operating system or architecture.';
    case 'HOST_NOT_FOUND':
      return 'Companion app not detected. You can still browse status and checksums here, or open the Web Portal to install manually.';
    case 'TIMEOUT':
      return 'The Companion app did not respond in time. Please check Diagnostics or try again.';
    case 'INVALID_RESPONSE':
      return 'Received an unexpected response from the Companion app.';
    case 'INTERNAL': {
      const safe = rawMessage?.trim();
      return safe && safe.length <= 160
        ? `Companion app error: ${safe}`
        : 'An unexpected error occurred in the Companion app.';
    }
  }
}

export function formatProgressStage(stage: ActiveOperationState['stage']): string {
  switch (stage) {
    case 'starting':
      return 'Starting…';
    case 'verifying':
      return 'Verifying signed ticket…';
    case 'consent':
      return 'Waiting for Companion confirmation…';
    case 'downloading':
      return 'Downloading…';
    case 'hashing':
      return 'Verifying SHA-256 checksum…';
    case 'installing':
      return 'Installing…';
    case 'finalizing':
      return 'Finalizing…';
    case 'done':
      return 'Completed';
    case 'error':
      return 'Failed';
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isOneOf<T extends string>(list: readonly T[], value: unknown): value is T {
  return typeof value === 'string' && list.includes(value as T);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string';
}

export function isValidInstalledAppRecord(raw: unknown): raw is InstalledAppRecord {
  if (!isRecord(raw)) return false;
  return (
    isValidAnyItemId(raw.id) &&
    typeof raw.name === 'string' &&
    typeof raw.version === 'string' &&
    isOneOf(PLATFORMS, raw.platform) &&
    isOneOf(INSTALL_STRATEGIES, raw.strategy) &&
    typeof raw.installPath === 'string' &&
    isNullableString(raw.entrypoint) &&
    Array.isArray(raw.launchArgs) &&
    raw.launchArgs.every((a) => typeof a === 'string') &&
    isNullableString(raw.sha256) &&
    Array.isArray(raw.shortcuts) &&
    raw.shortcuts.every((s) => typeof s === 'string') &&
    Array.isArray(raw.shims) &&
    raw.shims.every((s) => typeof s === 'string') &&
    (raw.pmKind === null || isOneOf(PACKAGE_MANAGER_KINDS, raw.pmKind)) &&
    isNullableString(raw.pmPackageId) &&
    (raw.installerKind === null || isOneOf(INSTALLER_KINDS, raw.installerKind)) &&
    isNullableString(raw.debPackage) &&
    typeof raw.installedAt === 'number' &&
    Number.isFinite(raw.installedAt) &&
    typeof raw.updatedAt === 'number' &&
    Number.isFinite(raw.updatedAt)
  );
}

export function isNativeProgressEvent(raw: unknown): raw is NativeProgressEvent {
  if (!isRecord(raw)) return false;
  return (
    raw.ok === true &&
    raw.event === 'progress' &&
    typeof raw.stage === 'string' &&
    PROGRESS_STAGES.has(raw.stage) &&
    (raw.percent === undefined || (typeof raw.percent === 'number' && Number.isFinite(raw.percent))) &&
    typeof raw.message === 'string' &&
    (raw.reqId === undefined || typeof raw.reqId === 'string')
  );
}

export function isValidPingResponse(raw: unknown): raw is NativePingResponse {
  if (!isRecord(raw)) return false;
  return (
    raw.ok === true &&
    raw.action === 'ping' &&
    typeof raw.version === 'string' &&
    (raw.os === 'windows' || raw.os === 'linux' || raw.os === 'other') &&
    (raw.arch === 'x64' || raw.arch === 'arm64' || raw.arch === 'other') &&
    (raw.platform === null || isOneOf(PLATFORMS, raw.platform)) &&
    typeof raw.policyWritable === 'boolean' &&
    typeof raw.managedDir === 'string' &&
    typeof raw.consentUi === 'string' &&
    CONSENT_UIS.has(raw.consentUi) &&
    (raw.polkitAgent === null || typeof raw.polkitAgent === 'boolean') &&
    typeof raw.chromeVariant === 'string' &&
    CHROME_VARIANTS.has(raw.chromeVariant) &&
    Array.isArray(raw.keyIds) &&
    raw.keyIds.every((k) => typeof k === 'string')
  );
}

export function isValidNativeResponse(raw: unknown): raw is NativeResponse {
  if (!isRecord(raw) || typeof raw.ok !== 'boolean') return false;
  if (raw.reqId !== undefined && typeof raw.reqId !== 'string') return false;

  if (!raw.ok) {
    return (
      typeof raw.error === 'string' &&
      NATIVE_ERROR_CODE_SET.has(raw.error) &&
      typeof raw.message === 'string'
    );
  }

  if (raw.event === 'progress') {
    return isNativeProgressEvent(raw);
  }

  switch (raw.action) {
    case 'ping':
      return isValidPingResponse(raw);
    case 'list':
      return (
        Array.isArray(raw.entries) &&
        raw.entries.every(
          (entry) =>
            isRecord(entry) &&
            isValidExtensionId(entry.extensionId) &&
            typeof entry.updateUrl === 'string',
        )
      );
    case 'state':
      return (
        Array.isArray(raw.apps) &&
        raw.apps.every(isValidInstalledAppRecord) &&
        Array.isArray(raw.managedExtensions) &&
        raw.managedExtensions.every(isValidExtensionId)
      );
    case 'execute':
      return (
        isValidAnyItemId(raw.itemId) &&
        isOneOf(ITEM_TYPES, raw.itemType) &&
        typeof raw.op === 'string' &&
        TICKET_OP_SET.has(raw.op) &&
        typeof raw.changed === 'boolean' &&
        (raw.version === undefined || typeof raw.version === 'string') &&
        (raw.installPath === undefined || typeof raw.installPath === 'string') &&
        (raw.requiresPolicyReload === undefined || typeof raw.requiresPolicyReload === 'boolean')
      );
    case 'uninstall_revoked':
      return (
        isValidAnyItemId(raw.itemId) &&
        isOneOf(ITEM_TYPES, raw.itemType) &&
        typeof raw.changed === 'boolean'
      );
    case 'launch':
      return (
        isValidAnyItemId(raw.itemId) &&
        (raw.pid === undefined || (typeof raw.pid === 'number' && Number.isFinite(raw.pid)))
      );
    case 'open_folder':
      return isValidAnyItemId(raw.itemId);
    case 'logs':
      return Array.isArray(raw.lines) && raw.lines.every((l) => typeof l === 'string');
    case 'self_update':
      return typeof raw.version === 'string' && typeof raw.changed === 'boolean';
    default:
      return false;
  }
}

export function isValidActiveOperationState(raw: unknown): raw is ActiveOperationState {
  if (!isRecord(raw)) return false;
  return (
    typeof raw.reqId === 'string' &&
    (raw.opKind === 'execute' ||
      raw.opKind === 'uninstall_revoked' ||
      raw.opKind === 'self_update') &&
    typeof raw.itemName === 'string' &&
    typeof raw.stage === 'string' &&
    typeof raw.message === 'string' &&
    (raw.status === 'running' || raw.status === 'succeeded' || raw.status === 'failed') &&
    typeof raw.updatedAt === 'number'
  );
}

export function formatOsLabel(os: 'windows' | 'linux' | 'other'): string {
  switch (os) {
    case 'windows':
      return 'Windows';
    case 'linux':
      return 'Linux';
    case 'other':
      return 'Other OS';
  }
}

export type NativeFinalResponse = Exclude<
  Extract<NativeResponse, { ok: true }>,
  NativeProgressEvent
>;

export type NativeCallResult =
  | { ok: true; response: NativeFinalResponse }
  | { ok: false; code: NativeClientErrorCode; message: string };

export function sendNativeMessageWithTimeout(
  request: NativeRequest,
  timeoutMs: number = NATIVE_SHORT_TIMEOUT_MS,
): Promise<NativeCallResult> {
  return new Promise<NativeCallResult>((resolve) => {
    let settled = false;
    const finish = (result: NativeCallResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };

    const timer = setTimeout(() => {
      finish({ ok: false, code: 'TIMEOUT', message: mapNativeError('TIMEOUT') });
    }, timeoutMs);

    try {
      chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, request, (rawResponse: unknown) => {
        const lastError = chrome.runtime.lastError;
        if (lastError) {
          finish({
            ok: false,
            code: 'HOST_NOT_FOUND',
            message: mapNativeError('HOST_NOT_FOUND'),
          });
          return;
        }

        if (!isValidNativeResponse(rawResponse) || isNativeProgressEvent(rawResponse)) {
          finish({
            ok: false,
            code: 'INVALID_RESPONSE',
            message: mapNativeError('INVALID_RESPONSE'),
          });
          return;
        }

        if (!rawResponse.ok) {
          finish({
            ok: false,
            code: rawResponse.error,
            message: mapNativeError(rawResponse.error, rawResponse.message),
          });
          return;
        }

        finish({ ok: true, response: rawResponse });
      });
    } catch {
      finish({
        ok: false,
        code: 'HOST_NOT_FOUND',
        message: mapNativeError('HOST_NOT_FOUND'),
      });
    }
  });
}
