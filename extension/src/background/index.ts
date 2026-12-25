import {
  NATIVE_HOST_NAME,
  isValidAnyItemId,
  isValidUtilityAppId,
  type NativeRequest,
} from '@extmanager/shared';
import {
  exchangeAuthCode,
  fetchCatalogItems,
  fetchLatestCompanionRelease,
  fetchMe,
  postLogout,
  requestCompanionUpdateTicket,
  requestInstallTicket,
  requestToolToken,
} from '../lib/api';
import {
  ACTIVE_OP_STORAGE_KEY,
  AUTH_STORAGE_KEY,
  CATALOG_CACHE_STORAGE_KEY,
  isSessionExpired,
  isValidCachedCatalogList,
  isValidStoredAuth,
  parseAuthRedirectUrl,
  type CachedCatalogEntry,
  type StoredAuth,
} from '../lib/auth';
import { toCachedCatalogEntries } from '../lib/catalog';
import { getAppConfig } from '../lib/config';
import {
  isValidExtensionRequest,
  type AuthStatePayload,
  type ExtensionRequest,
  type ExtensionResponseMap,
} from '../lib/messages';
import {
  NATIVE_OP_TIMEOUT_MS,
  NATIVE_SHORT_TIMEOUT_MS,
  isNativeProgressEvent,
  isValidActiveOperationState,
  isValidNativeResponse,
  mapNativeError,
  sendNativeMessageWithTimeout,
  type ActiveOperationState,
  type NativeFinalResponse,
} from '../lib/native';
import { generatePkcePair } from '../lib/pkce';
import { isTrustedExtensionSender } from '../lib/security';

// Coalesces concurrent login clicks within a single live SW invocation only.
// Persistent auth and operation state ALWAYS live in chrome.storage.
let activeLoginPromise: Promise<ExtensionResponseMap['auth.login']> | null = null;
let activePort: chrome.runtime.Port | null = null;

async function readStoredAuth(): Promise<StoredAuth | null> {
  const result = await chrome.storage.local.get(AUTH_STORAGE_KEY);
  const candidate = result[AUTH_STORAGE_KEY];
  if (!isValidStoredAuth(candidate)) {
    if (candidate !== undefined) {
      await clearStoredAuth();
    }
    return null;
  }
  if (isSessionExpired(candidate.expires_at)) {
    await clearStoredAuth();
    return null;
  }
  return candidate;
}

async function writeStoredAuth(auth: StoredAuth): Promise<void> {
  await chrome.storage.local.set({ [AUTH_STORAGE_KEY]: auth });
}

async function clearStoredAuth(): Promise<void> {
  await chrome.storage.local.remove([AUTH_STORAGE_KEY, CATALOG_CACHE_STORAGE_KEY]);
}

async function readCachedCatalog(): Promise<CachedCatalogEntry[]> {
  const result = await chrome.storage.local.get(CATALOG_CACHE_STORAGE_KEY);
  const candidate = result[CATALOG_CACHE_STORAGE_KEY];
  return isValidCachedCatalogList(candidate) ? candidate : [];
}

async function writeCachedCatalog(entries: CachedCatalogEntry[]): Promise<void> {
  await chrome.storage.local.set({ [CATALOG_CACHE_STORAGE_KEY]: entries });
}

async function readActiveOp(): Promise<ActiveOperationState | null> {
  const result = await chrome.storage.session.get(ACTIVE_OP_STORAGE_KEY);
  const candidate = result[ACTIVE_OP_STORAGE_KEY];
  return isValidActiveOperationState(candidate) ? candidate : null;
}

async function publishActiveOp(state: ActiveOperationState): Promise<void> {
  await chrome.storage.session.set({ [ACTIVE_OP_STORAGE_KEY]: state });
  try {
    await chrome.runtime.sendMessage({ event: 'op.progress', state });
  } catch {
    // Popup/catalog tab may be closed; state is persisted in chrome.storage.session.
  }
}

function toAuthState(auth: StoredAuth | null): AuthStatePayload {
  if (!auth) {
    return { authenticated: false, user: null, expires_at: null };
  }
  return { authenticated: true, user: auth.user, expires_at: auth.expires_at };
}

function launchWebAuthFlow(url: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    chrome.identity.launchWebAuthFlow({ url, interactive: true }, (responseUrl) => {
      const lastError = chrome.runtime.lastError;
      if (lastError) {
        reject(new Error(lastError.message ?? 'Sign-in flow failed.'));
        return;
      }
      if (!responseUrl) {
        reject(new Error('Sign-in did not return a response URL.'));
        return;
      }
      resolve(responseUrl);
    });
  });
}

function isUserCancelledError(message: string): boolean {
  const lower = message.toLowerCase();
  return (
    lower.includes('did not approve') ||
    lower.includes('canceled') ||
    lower.includes('cancelled') ||
    lower.includes('closed')
  );
}

async function performLogin(): Promise<ExtensionResponseMap['auth.login']> {
  const { apiBaseUrl } = getAppConfig();
  if (!apiBaseUrl) {
    return {
      ok: false,
      code: 'MISCONFIGURED',
      message: 'Extension API URL is not configured. Rebuild with VITE_API_BASE_URL.',
    };
  }

  let codeVerifier: string;
  let codeChallenge: string;
  try {
    ({ codeVerifier, codeChallenge } = await generatePkcePair());
  } catch {
    return {
      ok: false,
      code: 'AUTH_FAILED',
      message: 'Could not initialize secure sign-in parameters.',
    };
  }

  const redirectUrl = chrome.identity.getRedirectURL('cb');
  const authUrl = `${apiBaseUrl}/auth/google?client=extension&code_challenge=${encodeURIComponent(codeChallenge)}`;

  let finalUrl: string;
  try {
    finalUrl = await launchWebAuthFlow(authUrl);
  } catch (err) {
    const raw = err instanceof Error ? err.message : '';
    if (isUserCancelledError(raw)) {
      return { ok: false, code: 'AUTH_CANCELLED', message: 'Sign-in was cancelled.' };
    }
    return {
      ok: false,
      code: 'AUTH_FAILED',
      message: 'Sign-in window could not be completed. Please try again.',
    };
  }

  const parsed = parseAuthRedirectUrl(finalUrl, redirectUrl);
  if (!parsed.ok) {
    if (parsed.kind === 'oauth_error') {
      if (parsed.error === 'access_denied') {
        return {
          ok: false,
          code: 'AUTH_CANCELLED',
          message: 'Sign-in was denied or cancelled.',
        };
      }
      return {
        ok: false,
        code: 'AUTH_FAILED',
        message: parsed.errorDescription ?? 'Sign-in failed. Please try again.',
      };
    }
    return { ok: false, code: 'AUTH_FAILED', message: parsed.message };
  }

  const exchange = await exchangeAuthCode(apiBaseUrl, parsed.code, codeVerifier);
  if (!exchange.ok) {
    return { ok: false, code: exchange.code, message: exchange.message };
  }

  const stored: StoredAuth = {
    token: exchange.data.token,
    expires_at: exchange.data.expires_at,
    user: exchange.data.user,
  };
  await writeStoredAuth(stored);
  return { ok: true, data: toAuthState(stored) };
}

/**
 * Runs a long-lived companion operation over a persistent native port so the
 * MV3 service worker stays alive across downloads and OS consent dialogs.
 * Streams progress into chrome.storage.session and broadcasts to open views.
 */
async function runNativePortOperation(
  request: NativeRequest & { reqId: string },
  initialState: Omit<ActiveOperationState, 'reqId' | 'status' | 'stage' | 'message' | 'updatedAt'>,
): Promise<{ ok: true; data: ActiveOperationState } | { ok: false; code: 'BUSY'; message: string }> {
  if (activePort) {
    return {
      ok: false,
      code: 'BUSY',
      message: mapNativeError('BUSY'),
    };
  }

  const currentStored = await readActiveOp();
  if (currentStored?.status === 'running' && Date.now() - currentStored.updatedAt < NATIVE_OP_TIMEOUT_MS) {
    return {
      ok: false,
      code: 'BUSY',
      message: mapNativeError('BUSY'),
    };
  }

  let state: ActiveOperationState = {
    ...initialState,
    reqId: request.reqId,
    stage: 'starting',
    message: 'Handing off verified request to Companion app…',
    status: 'running',
    updatedAt: Date.now(),
  };

  await publishActiveOp(state);

  // Fire and run over a persistent connectNative port; return initial state immediately
  // so the popup can close/reopen freely while progress continues streaming.
  return new Promise((resolveStart) => {
    let port: chrome.runtime.Port;
    try {
      port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    } catch {
      const failedState: ActiveOperationState = {
        ...state,
        status: 'failed',
        stage: 'error',
        errorCode: 'HOST_NOT_FOUND',
        errorMessage: mapNativeError('HOST_NOT_FOUND'),
        message: mapNativeError('HOST_NOT_FOUND'),
        updatedAt: Date.now(),
      };
      void publishActiveOp(failedState).then(() =>
        resolveStart({ ok: true, data: failedState }),
      );
      return;
    }

    activePort = port;
    let settled = false;

    const cleanup = () => {
      clearTimeout(timeoutId);
      if (activePort === port) {
        activePort = null;
      }
      try {
        port.disconnect();
      } catch {
        // Already disconnected.
      }
    };

    const finish = (nextState: ActiveOperationState) => {
      if (settled) return;
      settled = true;
      state = nextState;
      cleanup();
      void publishActiveOp(nextState);
    };

    const timeoutId = setTimeout(() => {
      finish({
        ...state,
        status: 'failed',
        stage: 'error',
        errorCode: 'TIMEOUT',
        errorMessage: mapNativeError('TIMEOUT'),
        message: mapNativeError('TIMEOUT'),
        updatedAt: Date.now(),
      });
    }, NATIVE_OP_TIMEOUT_MS);

    port.onMessage.addListener((raw: unknown) => {
      if (!isValidNativeResponse(raw)) {
        finish({
          ...state,
          status: 'failed',
          stage: 'error',
          errorCode: 'INVALID_RESPONSE',
          errorMessage: mapNativeError('INVALID_RESPONSE'),
          message: mapNativeError('INVALID_RESPONSE'),
          updatedAt: Date.now(),
        });
        return;
      }

      if (raw.reqId !== undefined && raw.reqId !== request.reqId) {
        return;
      }

      if (isNativeProgressEvent(raw)) {
        state = {
          ...state,
          stage: raw.stage,
          percent: raw.percent,
          message: raw.message,
          updatedAt: Date.now(),
        };
        void publishActiveOp(state);
        return;
      }

      if (!raw.ok) {
        const friendly = mapNativeError(raw.error, raw.message);
        finish({
          ...state,
          status: 'failed',
          stage: 'error',
          errorCode: raw.error,
          errorMessage: friendly,
          message: friendly,
          updatedAt: Date.now(),
        });
        return;
      }

      const finalResponse: NativeFinalResponse = raw;
      if (finalResponse.action === 'execute') {
        const msg = finalResponse.changed
          ? finalResponse.op === 'uninstall'
            ? `${state.itemName} was removed.`
            : `${state.itemName} is ready${finalResponse.version ? ` (v${finalResponse.version})` : ''}.`
          : `${state.itemName} is already up to date.`;
        finish({
          ...state,
          status: 'succeeded',
          stage: 'done',
          percent: 100,
          message: msg,
          changed: finalResponse.changed,
          requiresPolicyReload: finalResponse.requiresPolicyReload,
          version: finalResponse.version,
          updatedAt: Date.now(),
        });
        return;
      }

      if (finalResponse.action === 'uninstall_revoked') {
        finish({
          ...state,
          status: 'succeeded',
          stage: 'done',
          percent: 100,
          message: finalResponse.changed
            ? `${state.itemName} was uninstalled.`
            : `${state.itemName} was already removed locally.`,
          changed: finalResponse.changed,
          requiresPolicyReload: finalResponse.itemType === 'chrome_extension',
          updatedAt: Date.now(),
        });
        return;
      }

      if (finalResponse.action === 'self_update') {
        finish({
          ...state,
          status: 'succeeded',
          stage: 'done',
          percent: 100,
          message: finalResponse.changed
            ? `Companion updated to v${finalResponse.version}.`
            : `Companion is already on v${finalResponse.version}.`,
          changed: finalResponse.changed,
          version: finalResponse.version,
          updatedAt: Date.now(),
        });
        return;
      }

      finish({
        ...state,
        status: 'failed',
        stage: 'error',
        errorCode: 'INVALID_RESPONSE',
        errorMessage: mapNativeError('INVALID_RESPONSE'),
        message: mapNativeError('INVALID_RESPONSE'),
        updatedAt: Date.now(),
      });
    });

    port.onDisconnect.addListener(() => {
      const lastError = chrome.runtime.lastError;
      if (settled) return;
      const errMsg = lastError ? mapNativeError('HOST_NOT_FOUND') : mapNativeError('INTERNAL', 'Companion connection closed unexpectedly.');
      finish({
        ...state,
        status: 'failed',
        stage: 'error',
        errorCode: lastError ? 'HOST_NOT_FOUND' : 'INTERNAL',
        errorMessage: errMsg,
        message: errMsg,
        updatedAt: Date.now(),
      });
    });

    try {
      port.postMessage(request);
      resolveStart({ ok: true, data: state });
    } catch {
      const failedState: ActiveOperationState = {
        ...state,
        status: 'failed',
        stage: 'error',
        errorCode: 'HOST_NOT_FOUND',
        errorMessage: mapNativeError('HOST_NOT_FOUND'),
        message: mapNativeError('HOST_NOT_FOUND'),
        updatedAt: Date.now(),
      };
      finish(failedState);
      resolveStart({ ok: true, data: failedState });
    }
  });
}

async function handleMessage<T extends ExtensionRequest>(
  message: T,
): Promise<ExtensionResponseMap[T['type']]> {
  const { apiBaseUrl } = getAppConfig();

  switch (message.type) {
    case 'auth.getState': {
      const auth = await readStoredAuth();
      return { ok: true, data: toAuthState(auth) } as ExtensionResponseMap[T['type']];
    }

    case 'auth.login': {
      if (!activeLoginPromise) {
        activeLoginPromise = performLogin().finally(() => {
          activeLoginPromise = null;
        });
      }
      return (await activeLoginPromise) as ExtensionResponseMap[T['type']];
    }

    case 'auth.logout': {
      const auth = await readStoredAuth();
      try {
        if (auth && apiBaseUrl) {
          await postLogout(apiBaseUrl, auth.token);
        }
      } finally {
        await clearStoredAuth();
      }
      return { ok: true, data: { signedOut: true } } as ExtensionResponseMap[T['type']];
    }

    case 'api.me': {
      if (!apiBaseUrl) {
        return {
          ok: false,
          code: 'MISCONFIGURED',
          message: 'Extension API URL is not configured.',
        } as ExtensionResponseMap[T['type']];
      }
      const auth = await readStoredAuth();
      if (!auth) {
        return {
          ok: false,
          code: 'UNAUTHENTICATED',
          message: 'Please sign in to continue.',
        } as ExtensionResponseMap[T['type']];
      }
      const result = await fetchMe({ apiBaseUrl, token: auth.token, onUnauthorized: clearStoredAuth });
      if (!result.ok) {
        return { ok: false, code: result.code, message: result.message } as ExtensionResponseMap[T['type']];
      }
      await writeStoredAuth({
        token: auth.token,
        expires_at: result.data.session.expires_at,
        user: result.data.user,
      });
      if (result.data.user.approval_status !== 'approved') {
        await chrome.storage.local.remove(CATALOG_CACHE_STORAGE_KEY);
      }
      return { ok: true, data: result.data } as ExtensionResponseMap[T['type']];
    }

    case 'api.listItems': {
      if (!apiBaseUrl) {
        return {
          ok: false,
          code: 'MISCONFIGURED',
          message: 'Extension API URL is not configured.',
        } as ExtensionResponseMap[T['type']];
      }
      const auth = await readStoredAuth();
      if (!auth) {
        return {
          ok: false,
          code: 'UNAUTHENTICATED',
          message: 'Please sign in to continue.',
        } as ExtensionResponseMap[T['type']];
      }
      const result = await fetchCatalogItems({
        apiBaseUrl,
        token: auth.token,
        onUnauthorized: clearStoredAuth,
      });
      if (!result.ok) {
        if (result.code === 'ACCOUNT_PENDING') {
          await Promise.all([
            writeStoredAuth({
              ...auth,
              user: { ...auth.user, approval_status: 'pending', approved_by: null, approved_at: null },
            }),
            chrome.storage.local.remove(CATALOG_CACHE_STORAGE_KEY),
          ]);
        }
        return { ok: false, code: result.code, message: result.message } as ExtensionResponseMap[T['type']];
      }
      await writeCachedCatalog(toCachedCatalogEntries(result.data));
      return { ok: true, data: result.data } as ExtensionResponseMap[T['type']];
    }

    case 'api.companionLatest': {
      if (!apiBaseUrl) {
        return {
          ok: false,
          code: 'MISCONFIGURED',
          message: 'Extension API URL is not configured.',
        } as ExtensionResponseMap[T['type']];
      }
      const auth = await readStoredAuth();
      if (!auth) {
        return {
          ok: false,
          code: 'UNAUTHENTICATED',
          message: 'Please sign in to continue.',
        } as ExtensionResponseMap[T['type']];
      }
      const result = await fetchLatestCompanionRelease(message.platform, {
        apiBaseUrl,
        token: auth.token,
        onUnauthorized: clearStoredAuth,
      });
      if (!result.ok) {
        return { ok: false, code: result.code, message: result.message } as ExtensionResponseMap[T['type']];
      }
      return { ok: true, data: result.data } as ExtensionResponseMap[T['type']];
    }

    case 'cache.getCatalog': {
      const entries = await readCachedCatalog();
      return { ok: true, data: entries } as ExtensionResponseMap[T['type']];
    }

    case 'companion.ping': {
      const result = await sendNativeMessageWithTimeout(
        { action: 'ping', reqId: crypto.randomUUID() },
        NATIVE_SHORT_TIMEOUT_MS,
      );
      if (!result.ok) {
        return { ok: false, code: result.code, message: result.message } as ExtensionResponseMap[T['type']];
      }
      if (result.response.action !== 'ping') {
        return {
          ok: false,
          code: 'INVALID_RESPONSE',
          message: mapNativeError('INVALID_RESPONSE'),
        } as ExtensionResponseMap[T['type']];
      }
      return { ok: true, data: result.response } as ExtensionResponseMap[T['type']];
    }

    case 'companion.list': {
      const result = await sendNativeMessageWithTimeout(
        { action: 'list', reqId: crypto.randomUUID() },
        NATIVE_SHORT_TIMEOUT_MS,
      );
      if (!result.ok) {
        return { ok: false, code: result.code, message: result.message } as ExtensionResponseMap[T['type']];
      }
      if (result.response.action !== 'list') {
        return {
          ok: false,
          code: 'INVALID_RESPONSE',
          message: mapNativeError('INVALID_RESPONSE'),
        } as ExtensionResponseMap[T['type']];
      }
      return { ok: true, data: { entries: result.response.entries } } as ExtensionResponseMap[T['type']];
    }

    case 'companion.state': {
      const result = await sendNativeMessageWithTimeout(
        { action: 'state', reqId: crypto.randomUUID() },
        NATIVE_SHORT_TIMEOUT_MS,
      );
      if (!result.ok) {
        return { ok: false, code: result.code, message: result.message } as ExtensionResponseMap[T['type']];
      }
      if (result.response.action !== 'state') {
        return {
          ok: false,
          code: 'INVALID_RESPONSE',
          message: mapNativeError('INVALID_RESPONSE'),
        } as ExtensionResponseMap[T['type']];
      }
      return {
        ok: true,
        data: {
          apps: result.response.apps,
          managedExtensions: result.response.managedExtensions,
        },
      } as ExtensionResponseMap[T['type']];
    }

    case 'companion.logs': {
      const limit = Math.min(Math.max(message.limit ?? 50, 1), 200);
      const result = await sendNativeMessageWithTimeout(
        { action: 'logs', reqId: crypto.randomUUID(), limit },
        NATIVE_SHORT_TIMEOUT_MS,
      );
      if (!result.ok) {
        return { ok: false, code: result.code, message: result.message } as ExtensionResponseMap[T['type']];
      }
      if (result.response.action !== 'logs') {
        return {
          ok: false,
          code: 'INVALID_RESPONSE',
          message: mapNativeError('INVALID_RESPONSE'),
        } as ExtensionResponseMap[T['type']];
      }
      return { ok: true, data: { lines: result.response.lines } } as ExtensionResponseMap[T['type']];
    }

    case 'companion.execute': {
      if (!apiBaseUrl) {
        return {
          ok: false,
          code: 'MISCONFIGURED',
          message: 'Extension API URL is not configured.',
        } as ExtensionResponseMap[T['type']];
      }
      if (!isValidAnyItemId(message.itemId)) {
        return {
          ok: false,
          code: 'INVALID_REQUEST',
          message: mapNativeError('INVALID_REQUEST'),
        } as ExtensionResponseMap[T['type']];
      }
      const auth = await readStoredAuth();
      if (!auth) {
        return {
          ok: false,
          code: 'UNAUTHENTICATED',
          message: 'Please sign in to continue.',
        } as ExtensionResponseMap[T['type']];
      }

      const ticketRes = await requestInstallTicket(message.itemId, message.platform, message.op, {
        apiBaseUrl,
        token: auth.token,
        onUnauthorized: clearStoredAuth,
      });
      if (!ticketRes.ok) {
        return {
          ok: false,
          code: ticketRes.code,
          message: ticketRes.message,
        } as ExtensionResponseMap[T['type']];
      }

      const opRes = await runNativePortOperation(
        {
          action: 'execute',
          reqId: crypto.randomUUID(),
          ticket: ticketRes.data,
        },
        {
          opKind: 'execute',
          itemId: message.itemId,
          itemName: message.itemName,
          itemType: message.itemType,
          ticketOp: message.op,
        },
      );
      if (!opRes.ok) {
        return { ok: false, code: opRes.code, message: opRes.message } as ExtensionResponseMap[T['type']];
      }
      return { ok: true, data: opRes.data } as ExtensionResponseMap[T['type']];
    }

    case 'companion.uninstallRevoked': {
      if (!isValidAnyItemId(message.itemId)) {
        return {
          ok: false,
          code: 'INVALID_REQUEST',
          message: mapNativeError('INVALID_REQUEST'),
        } as ExtensionResponseMap[T['type']];
      }
      const opRes = await runNativePortOperation(
        {
          action: 'uninstall_revoked',
          reqId: crypto.randomUUID(),
          itemId: message.itemId,
          itemType: message.itemType,
        },
        {
          opKind: 'uninstall_revoked',
          itemId: message.itemId,
          itemName: message.itemName,
          itemType: message.itemType,
          ticketOp: 'uninstall',
        },
      );
      if (!opRes.ok) {
        return { ok: false, code: opRes.code, message: opRes.message } as ExtensionResponseMap[T['type']];
      }
      return { ok: true, data: opRes.data } as ExtensionResponseMap[T['type']];
    }

    case 'companion.selfUpdate': {
      if (!apiBaseUrl) {
        return {
          ok: false,
          code: 'MISCONFIGURED',
          message: 'Extension API URL is not configured.',
        } as ExtensionResponseMap[T['type']];
      }
      const auth = await readStoredAuth();
      if (!auth) {
        return {
          ok: false,
          code: 'UNAUTHENTICATED',
          message: 'Please sign in to continue.',
        } as ExtensionResponseMap[T['type']];
      }

      const ticketRes = await requestCompanionUpdateTicket(message.platform, {
        apiBaseUrl,
        token: auth.token,
        onUnauthorized: clearStoredAuth,
      });
      if (!ticketRes.ok) {
        return {
          ok: false,
          code: ticketRes.code,
          message: ticketRes.message,
        } as ExtensionResponseMap[T['type']];
      }

      const opRes = await runNativePortOperation(
        {
          action: 'self_update',
          reqId: crypto.randomUUID(),
          ticket: ticketRes.data,
        },
        {
          opKind: 'self_update',
          itemName: `Companion v${message.targetVersion}`,
        },
      );
      if (!opRes.ok) {
        return { ok: false, code: opRes.code, message: opRes.message } as ExtensionResponseMap[T['type']];
      }
      return { ok: true, data: opRes.data } as ExtensionResponseMap[T['type']];
    }

    case 'companion.launch': {
      if (!isValidUtilityAppId(message.itemId)) {
        return {
          ok: false,
          code: 'INVALID_REQUEST',
          message: mapNativeError('INVALID_REQUEST'),
        } as ExtensionResponseMap[T['type']];
      }

      let toolToken: string | undefined;
      if (message.useToolSecrets) {
        if (!apiBaseUrl) {
          return {
            ok: false,
            code: 'MISCONFIGURED',
            message: 'Extension API URL is not configured.',
          } as ExtensionResponseMap[T['type']];
        }
        const auth = await readStoredAuth();
        if (!auth) {
          return {
            ok: false,
            code: 'UNAUTHENTICATED',
            message: 'Please sign in to launch this tool with team credentials.',
          } as ExtensionResponseMap[T['type']];
        }
        // Token stays strictly inside the background SW and goes directly to native launch.
        const tokenRes = await requestToolToken(message.itemId, {
          apiBaseUrl,
          token: auth.token,
          onUnauthorized: clearStoredAuth,
        });
        if (!tokenRes.ok) {
          return {
            ok: false,
            code: tokenRes.code,
            message: tokenRes.message,
          } as ExtensionResponseMap[T['type']];
        }
        toolToken = tokenRes.data.token;
      }

      const result = await sendNativeMessageWithTimeout(
        {
          action: 'launch',
          reqId: crypto.randomUUID(),
          itemId: message.itemId,
          ...(toolToken ? { apiBaseUrl, toolToken } : {}),
        },
        NATIVE_SHORT_TIMEOUT_MS,
      );
      if (!result.ok) {
        return { ok: false, code: result.code, message: result.message } as ExtensionResponseMap[T['type']];
      }
      if (result.response.action !== 'launch') {
        return {
          ok: false,
          code: 'INVALID_RESPONSE',
          message: mapNativeError('INVALID_RESPONSE'),
        } as ExtensionResponseMap[T['type']];
      }
      return {
        ok: true,
        data: { itemId: result.response.itemId, pid: result.response.pid },
      } as ExtensionResponseMap[T['type']];
    }

    case 'companion.openFolder': {
      if (!isValidUtilityAppId(message.itemId)) {
        return {
          ok: false,
          code: 'INVALID_REQUEST',
          message: mapNativeError('INVALID_REQUEST'),
        } as ExtensionResponseMap[T['type']];
      }
      const result = await sendNativeMessageWithTimeout(
        { action: 'open_folder', reqId: crypto.randomUUID(), itemId: message.itemId },
        NATIVE_SHORT_TIMEOUT_MS,
      );
      if (!result.ok) {
        return { ok: false, code: result.code, message: result.message } as ExtensionResponseMap[T['type']];
      }
      if (result.response.action !== 'open_folder') {
        return {
          ok: false,
          code: 'INVALID_RESPONSE',
          message: mapNativeError('INVALID_RESPONSE'),
        } as ExtensionResponseMap[T['type']];
      }
      return { ok: true, data: { itemId: result.response.itemId } } as ExtensionResponseMap[T['type']];
    }

    case 'op.getActive': {
      const state = await readActiveOp();
      return { ok: true, data: state } as ExtensionResponseMap[T['type']];
    }

    case 'op.dismiss': {
      const current = await readActiveOp();
      if (current?.status !== 'running') {
        await chrome.storage.session.remove(ACTIVE_OP_STORAGE_KEY);
      }
      return { ok: true, data: { dismissed: true } } as ExtensionResponseMap[T['type']];
    }
  }
}

// Register listener synchronously at top level (MV3 service worker requirement).
chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  if (!isTrustedExtensionSender(sender, chrome.runtime.id)) {
    return false;
  }

  if (!isValidExtensionRequest(message)) {
    sendResponse({
      ok: false,
      code: 'INVALID_MESSAGE',
      message: 'Invalid request message.',
    });
    return false;
  }

  (async () => {
    try {
      const response = await handleMessage(message);
      sendResponse(response);
    } catch {
      sendResponse({
        ok: false,
        code: 'INTERNAL',
        message: 'Unexpected background service error.',
      });
    }
  })();

  return true; // keep channel open for async response
});
