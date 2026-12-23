import {
  ITEM_TYPES,
  PLATFORMS,
  TICKET_OPS,
  isValidAnyItemId,
  isValidUtilityAppId,
  type ApiErrorCode,
  type CatalogItemType,
  type CompanionRelease,
  type InstalledAppRecord,
  type MeResponse,
  type NativePingResponse,
  type Platform,
  type TicketOp,
  type User,
  type UserCatalogItem,
} from '@extmanager/shared';
import type { CachedCatalogEntry } from './auth';
import type { ActiveOperationState, NativeClientErrorCode } from './native';

export type ExtensionRequest =
  | { type: 'auth.getState' }
  | { type: 'auth.login' }
  | { type: 'auth.logout' }
  | { type: 'api.me' }
  | { type: 'api.listItems' }
  | { type: 'api.companionLatest'; platform: Platform }
  | { type: 'cache.getCatalog' }
  | { type: 'companion.ping' }
  | { type: 'companion.list' }
  | { type: 'companion.state' }
  | { type: 'companion.logs'; limit?: number }
  | {
      type: 'companion.execute';
      itemId: string;
      itemName: string;
      itemType: CatalogItemType;
      platform: Platform;
      op: TicketOp;
    }
  | {
      type: 'companion.uninstallRevoked';
      itemId: string;
      itemName: string;
      itemType: CatalogItemType;
    }
  | {
      type: 'companion.selfUpdate';
      platform: Platform;
      targetVersion: string;
    }
  | {
      type: 'companion.launch';
      itemId: string;
      useToolSecrets: boolean;
    }
  | { type: 'companion.openFolder'; itemId: string }
  | { type: 'op.getActive' }
  | { type: 'op.dismiss' };

export interface AuthStatePayload {
  authenticated: boolean;
  user: User | null;
  expires_at: number | null;
}

export interface CompanionListPayload {
  entries: { extensionId: string; updateUrl: string }[];
}

export interface CompanionStatePayload {
  apps: InstalledAppRecord[];
  managedExtensions: string[];
}

export interface CompanionLaunchPayload {
  itemId: string;
  pid?: number;
}

export interface CompanionLogsPayload {
  lines: string[];
}

export interface ProgressBroadcast {
  event: 'op.progress';
  state: ActiveOperationState;
}

export type MessageErrorCode =
  | ApiErrorCode
  | NativeClientErrorCode
  | 'AUTH_CANCELLED'
  | 'AUTH_FAILED'
  | 'NETWORK_ERROR'
  | 'INVALID_MESSAGE'
  | 'UNAUTHORIZED_SENDER'
  | 'MISCONFIGURED';

export type MessageResult<T> =
  | { ok: true; data: T }
  | { ok: false; code: MessageErrorCode; message: string };

export interface ExtensionResponseMap {
  'auth.getState': MessageResult<AuthStatePayload>;
  'auth.login': MessageResult<AuthStatePayload>;
  'auth.logout': MessageResult<{ signedOut: true }>;
  'api.me': MessageResult<MeResponse>;
  'api.listItems': MessageResult<UserCatalogItem[]>;
  'api.companionLatest': MessageResult<{ release: CompanionRelease | null }>;
  'cache.getCatalog': MessageResult<CachedCatalogEntry[]>;
  'companion.ping': MessageResult<NativePingResponse>;
  'companion.list': MessageResult<CompanionListPayload>;
  'companion.state': MessageResult<CompanionStatePayload>;
  'companion.logs': MessageResult<CompanionLogsPayload>;
  'companion.execute': MessageResult<ActiveOperationState>;
  'companion.uninstallRevoked': MessageResult<ActiveOperationState>;
  'companion.selfUpdate': MessageResult<ActiveOperationState>;
  'companion.launch': MessageResult<CompanionLaunchPayload>;
  'companion.openFolder': MessageResult<{ itemId: string }>;
  'op.getActive': MessageResult<ActiveOperationState | null>;
  'op.dismiss': MessageResult<{ dismissed: true }>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isOneOf<T extends string>(list: readonly T[], value: unknown): value is T {
  return typeof value === 'string' && list.includes(value as T);
}

export function isValidExtensionRequest(raw: unknown): raw is ExtensionRequest {
  if (!isRecord(raw) || typeof raw.type !== 'string') return false;
  switch (raw.type) {
    case 'auth.getState':
    case 'auth.login':
    case 'auth.logout':
    case 'api.me':
    case 'api.listItems':
    case 'cache.getCatalog':
    case 'companion.ping':
    case 'companion.list':
    case 'companion.state':
    case 'op.getActive':
    case 'op.dismiss':
      return true;
    case 'api.companionLatest':
      return isOneOf(PLATFORMS, raw.platform);
    case 'companion.logs':
      return (
        raw.limit === undefined ||
        (typeof raw.limit === 'number' &&
          Number.isInteger(raw.limit) &&
          raw.limit >= 1 &&
          raw.limit <= 200)
      );
    case 'companion.execute':
      return (
        isValidAnyItemId(raw.itemId) &&
        typeof raw.itemName === 'string' &&
        raw.itemName.length > 0 &&
        raw.itemName.length <= 200 &&
        isOneOf(ITEM_TYPES, raw.itemType) &&
        isOneOf(PLATFORMS, raw.platform) &&
        isOneOf(TICKET_OPS, raw.op)
      );
    case 'companion.uninstallRevoked':
      return (
        isValidAnyItemId(raw.itemId) &&
        typeof raw.itemName === 'string' &&
        raw.itemName.length > 0 &&
        raw.itemName.length <= 200 &&
        isOneOf(ITEM_TYPES, raw.itemType)
      );
    case 'companion.selfUpdate':
      return (
        isOneOf(PLATFORMS, raw.platform) &&
        typeof raw.targetVersion === 'string' &&
        raw.targetVersion.length > 0 &&
        raw.targetVersion.length <= 64
      );
    case 'companion.launch':
      return isValidUtilityAppId(raw.itemId) && typeof raw.useToolSecrets === 'boolean';
    case 'companion.openFolder':
      return isValidUtilityAppId(raw.itemId);
    default:
      return false;
  }
}

export async function sendExtensionMessage<T extends ExtensionRequest>(
  message: T,
): Promise<ExtensionResponseMap[T['type']]> {
  try {
    const response = (await chrome.runtime.sendMessage(message)) as
      | ExtensionResponseMap[T['type']]
      | undefined;
    if (!response || typeof response !== 'object' || typeof response.ok !== 'boolean') {
      return {
        ok: false,
        code: 'INVALID_RESPONSE',
        message: 'Background service did not return a valid response.',
      } as ExtensionResponseMap[T['type']];
    }
    return response;
  } catch {
    return {
      ok: false,
      code: 'INTERNAL',
      message: 'Could not communicate with the extension background service.',
    } as ExtensionResponseMap[T['type']];
  }
}
