import {
  CWS_UPDATE_HOST,
  CWS_UPDATE_PATH,
  isAllowedDownloadUrl,
  isValidExtensionId,
} from '@extmanager/shared';
import { Hono } from 'hono';
import {
  type AppEnv,
  getAllowedGithubOwners,
  getR2PublicHost,
  normalizeOrigin,
} from '../env';
import { hasRawPathTraversal } from '../lib/artifacts';
import { AppError } from '../lib/errors';
import { fetchAllowlistedWithRedirects, readBoundedText } from '../lib/fetch-safe';

const MAX_UPDATE_XML_BYTES = 1024 * 1024; // 1 MiB
const CRX_FILE_RE = /^([a-p]{32})\.crx$/;

interface PublicExtensionRow {
  id: string;
  name: string;
  description: string;
  version: string;
  update_xml_url: string | null;
  crx_url: string | null;
}

function isCwsOnlyExtension(updateXmlUrl: string | null, crxUrl: string | null): boolean {
  if (crxUrl && crxUrl.trim().length > 0) {
    return false;
  }
  if (!updateXmlUrl) {
    return true;
  }
  try {
    const u = new URL(updateXmlUrl);
    return u.hostname.toLowerCase() === CWS_UPDATE_HOST && u.pathname === CWS_UPDATE_PATH;
  } catch {
    return true;
  }
}

function escapeXml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function decodeXmlEntities(value: string): string {
  return value.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (full, entity: string) => {
    switch (entity) {
      case 'amp':
        return '&';
      case 'lt':
        return '<';
      case 'gt':
        return '>';
      case 'quot':
        return '"';
      case 'apos':
        return "'";
      default: {
        if (entity.startsWith('#x')) {
          const cp = Number.parseInt(entity.slice(2), 16);
          return Number.isFinite(cp) && cp > 0 ? String.fromCodePoint(cp) : full;
        }
        if (entity.startsWith('#')) {
          const cp = Number.parseInt(entity.slice(1), 10);
          return Number.isFinite(cp) && cp > 0 ? String.fromCodePoint(cp) : full;
        }
        return full;
      }
    }
  });
}

function getXmlAttr(attrs: string, name: string): string | null {
  const re = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i');
  const match = re.exec(attrs);
  const raw = match?.[1] ?? match?.[2];
  return raw !== undefined ? decodeXmlEntities(raw).trim() : null;
}

export function extractCodebaseFromUpdateXml(xml: string, extensionId: string): string | null {
  const appRe = /<app\b([^>]*)>([\s\S]*?)<\/app>/gi;
  const appBlocks: Array<{ attrs: string; body: string; appid: string | null }> = [];
  let match: RegExpExecArray | null;
  while ((match = appRe.exec(xml)) !== null) {
    const attrs = match[1] ?? '';
    const body = match[2] ?? '';
    appBlocks.push({ attrs, body, appid: getXmlAttr(attrs, 'appid') });
  }

  let searchSpace: string | null = null;
  if (appBlocks.length > 0) {
    const exact = appBlocks.find((b) => b.appid === extensionId);
    if (exact) {
      searchSpace = exact.body;
    } else if (appBlocks.length === 1 && !appBlocks[0]?.appid) {
      searchSpace = appBlocks[0]?.body ?? null;
    } else {
      return null;
    }
  } else {
    searchSpace = xml;
  }

  if (!searchSpace) return null;
  const updatecheckMatch = /<updatecheck\b([^>]*?)\/?>/i.exec(searchSpace);
  if (!updatecheckMatch) return null;
  const codebase = getXmlAttr(updatecheckMatch[1] ?? '', 'codebase');
  return codebase && codebase.length > 0 ? codebase : null;
}

export const extensionsPublicRoutes = new Hono<AppEnv>();

extensionsPublicRoutes.get('/update.xml', async (c) => {
  const xParams = c.req.queries('x') ?? [];
  const requestedIds = new Set<string>();
  for (const x of xParams) {
    const id = new URLSearchParams(x).get('id');
    if (id && isValidExtensionId(id)) {
      requestedIds.add(id);
    }
  }

  const { results } = await c.env.DB.prepare(
    `SELECT ci.id, ci.name, ci.description, ci.version, cm.update_xml_url, cm.crx_url
     FROM catalog_items ci
     JOIN chrome_extension_meta cm ON cm.item_id = ci.id
     WHERE ci.type = 'chrome_extension' AND ci.is_active = 1
     ORDER BY ci.id ASC`,
  ).all<PublicExtensionRow>();

  const publicBase = normalizeOrigin(c.env.PUBLIC_BASE_URL);
  const matching = results.filter((row) => {
    if (isCwsOnlyExtension(row.update_xml_url, row.crx_url)) return false;
    if (xParams.length > 0) {
      return requestedIds.has(row.id);
    }
    return true;
  });

  const appEntries = matching
    .map((row) => {
      const appIdXml = escapeXml(row.id);
      const codebaseXml = escapeXml(`${publicBase}/api/extensions/crx/${row.id}.crx`);
      const versionXml = escapeXml(row.version);
      return `  <app appid="${appIdXml}">\n    <updatecheck codebase="${codebaseXml}" version="${versionXml}" />\n  </app>`;
    })
    .join('\n');

  const xmlBody = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<gupdate xmlns="http://www.google.com/update2/response" protocol="2.0">',
    ...(appEntries ? [appEntries] : []),
    '</gupdate>',
    '',
  ].join('\n');

  return c.body(xmlBody, 200, {
    'Content-Type': 'application/xml; charset=utf-8',
  });
});

const MANAGER_FALLBACK_UPDATE_XML_URL =
  'https://github.com/danprav04/ext-manager/releases/latest/download/update.xml';
const MANAGER_FALLBACK_CRX_URL =
  'https://github.com/danprav04/ext-manager/releases/download/v2.4.2/extmanager-extension-0.2.1.crx';

async function loadPublicExtensionRow(
  env: AppEnv['Bindings'],
  id: string,
): Promise<PublicExtensionRow | null> {
  const row = await env.DB.prepare(
    `SELECT ci.id, ci.name, ci.description, ci.version, cm.update_xml_url, cm.crx_url
     FROM catalog_items ci
     JOIN chrome_extension_meta cm ON cm.item_id = ci.id
     WHERE ci.id = ? AND ci.type = 'chrome_extension' AND ci.is_active = 1`,
  )
    .bind(id)
    .first<PublicExtensionRow>();
  if (row) return row;

  const managerExtId = env.MANAGER_EXTENSION_ID?.trim() ?? '';
  if (managerExtId && id === managerExtId) {
    return {
      id: managerExtId,
      name: 'Team Tool & Extension Catalog',
      description: 'ExtManager Chrome Extension for browsing and managing approved team tools.',
      version: 'latest',
      update_xml_url: MANAGER_FALLBACK_UPDATE_XML_URL,
      crx_url: null,
    };
  }
  return null;
}

function parseRetryDelayMs(res: Response, fallbackMs: number): number {
  const retryAfter = res.headers.get('Retry-After');
  if (!retryAfter) return fallbackMs;
  const seconds = Number.parseInt(retryAfter.trim(), 10);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(seconds * 1000, 2000);
  }
  return fallbackMs;
}

async function fetchAllowlistedWithRetry(
  url: string,
  allowedGithubOwners: readonly string[],
  r2PublicHost: string | null,
  headers: Record<string, string>,
): Promise<Response | null> {
  let res: Response | null = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    const fetched = await fetchAllowlistedWithRedirects(
      url,
      allowedGithubOwners,
      r2PublicHost,
      headers,
    );
    res = fetched.response;
    if (res.ok || (res.status !== 429 && res.status !== 503)) {
      return res;
    }
    const delayMs = parseRetryDelayMs(res, 500 * (attempt + 1));
    try {
      await res.body?.cancel();
    } catch {
      // ignore cancel errors
    }
    if (attempt < 2) {
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }
  return res;
}

extensionsPublicRoutes.get('/crx/:file', async (c) => {
  const file = c.req.param('file');
  const fileMatch = CRX_FILE_RE.exec(file);
  if (!fileMatch || !fileMatch[1]) {
    throw new AppError(404, 'NOT_FOUND', 'Extension package not found');
  }
  const id = fileMatch[1];

  const row = await loadPublicExtensionRow(c.env, id);

  if (!row || isCwsOnlyExtension(row.update_xml_url, row.crx_url)) {
    throw new AppError(404, 'NOT_FOUND', 'Extension package not found');
  }

  const allowedGithubOwners = getAllowedGithubOwners(c.env.ALLOWED_GITHUB_OWNERS);
  const r2PublicHost = getR2PublicHost(c.env.R2_PUBLIC_HOST);
  const publicBase = normalizeOrigin(c.env.PUBLIC_BASE_URL);
  const cache = typeof caches !== 'undefined' ? (caches as unknown as { default?: Cache }).default : undefined;

  let execCtx: { waitUntil(p: Promise<unknown>): void } | null = null;
  try {
    execCtx = c.executionCtx;
  } catch {
    execCtx = null;
  }

  let resolvedCrxUrl: string | null = row.crx_url?.trim() || null;

  if (!resolvedCrxUrl) {
    if (!row.update_xml_url) {
      throw new AppError(404, 'NOT_FOUND', 'Extension package URL is not configured');
    }

    const xmlCacheKey = `${publicBase}/_cache/xml-codebase/${id}?u=${encodeURIComponent(row.update_xml_url)}`;
    if (cache) {
      try {
        const cachedCodebase = await cache.match(xmlCacheKey);
        if (cachedCodebase) {
          const text = (await cachedCodebase.text()).trim();
          if (text) resolvedCrxUrl = text;
        }
      } catch {
        // Ignore cache read error.
      }
    }

    if (!resolvedCrxUrl) {
      const xmlRes = await fetchAllowlistedWithRetry(
        row.update_xml_url,
        allowedGithubOwners,
        r2PublicHost,
        {
          'User-Agent': 'ToolManager-Worker/2.0',
          Accept: 'application/xml,text/xml,*/*',
        },
      );

      if (!xmlRes || !xmlRes.ok) {
        const managerExtId = c.env.MANAGER_EXTENSION_ID?.trim() ?? '';
        const isTransient = !xmlRes || xmlRes.status === 429 || xmlRes.status === 503;
        if (managerExtId && id === managerExtId && isTransient) {
          resolvedCrxUrl = MANAGER_FALLBACK_CRX_URL;
        } else {
          throw new AppError(
            502,
            'UPSTREAM_ERROR',
            `Failed to fetch extension update manifest (HTTP ${xmlRes?.status ?? 502})`,
          );
        }
      } else {
        const xmlText = await readBoundedText(xmlRes, MAX_UPDATE_XML_BYTES, 'Update manifest');
        const codebase = extractCodebaseFromUpdateXml(xmlText, row.id);
        if (!codebase) {
          throw new AppError(
            502,
            'UPSTREAM_ERROR',
            'Update manifest did not contain a valid codebase URL for this extension',
          );
        }

        if (
          hasRawPathTraversal(codebase) ||
          !isAllowedDownloadUrl(codebase, {
            allowedGithubOwners,
            r2PublicHost,
            allowCwsUpdateUrl: false,
          })
        ) {
          throw new AppError(
            502,
            'UPSTREAM_ERROR',
            'Resolved extension codebase URL is not allowlisted',
          );
        }

        resolvedCrxUrl = codebase;
        if (cache && execCtx) {
          execCtx.waitUntil(
            cache
              .put(
                xmlCacheKey,
                new Response(codebase, {
                  status: 200,
                  headers: {
                    'Content-Type': 'text/plain; charset=utf-8',
                    'Cache-Control': 'public, max-age=300',
                  },
                }),
              )
              .catch(() => {
                // Ignore cache write error.
              }),
          );
        }
      }
    }
  }

  const cacheKeyUrl = `${publicBase}/_cache/crx/${id}?v=${encodeURIComponent(row.version)}&u=${encodeURIComponent(resolvedCrxUrl)}`;

  if (cache) {
    try {
      const cached = await cache.match(cacheKeyUrl);
      if (cached) {
        const hitHeaders = new Headers(cached.headers);
        hitHeaders.set('Content-Type', 'application/x-chrome-extension');
        hitHeaders.set('Cache-Control', 'no-store');
        return new Response(cached.body, { status: 200, headers: hitHeaders });
      }
    } catch {
      // Ignore edge cache lookup failures and fall back to upstream fetch.
    }
  }

  const crxRes = await fetchAllowlistedWithRetry(
    resolvedCrxUrl,
    allowedGithubOwners,
    r2PublicHost,
    { 'User-Agent': 'ToolManager-Worker/2.0' },
  );

  if (!crxRes || !crxRes.ok) {
    throw new AppError(
      502,
      'UPSTREAM_ERROR',
      `Upstream CRX download failed with HTTP ${crxRes?.status ?? 502}`,
    );
  }

  const headers = new Headers();
  headers.set('Content-Type', 'application/x-chrome-extension');
  headers.set('Cache-Control', 'no-store');
  const contentLength = crxRes.headers.get('Content-Length');
  if (contentLength && /^\d+$/.test(contentLength)) {
    headers.set('Content-Length', contentLength);
  }

  if (cache && execCtx && crxRes.body) {
    const [clientStream, cacheStream] = crxRes.body.tee();
    const cacheHeaders = new Headers(headers);
    cacheHeaders.set('Cache-Control', 'public, max-age=3600');
    const cacheResponse = new Response(cacheStream, { status: 200, headers: cacheHeaders });
    execCtx.waitUntil(
      cache.put(cacheKeyUrl, cacheResponse).catch(() => {
        // Ignore edge cache write failures.
      }),
    );
    return new Response(clientStream, { status: 200, headers });
  }

  return new Response(crxRes.body, {
    status: 200,
    headers,
  });
});

extensionsPublicRoutes.get('/install/:id', async (c) => {
  const id = c.req.param('id');
  if (!isValidExtensionId(id)) {
    throw new AppError(404, 'NOT_FOUND', 'Extension not found');
  }

  const row = await loadPublicExtensionRow(c.env, id);

  if (!row) {
    throw new AppError(404, 'NOT_FOUND', 'Extension not found or inactive');
  }

  if (isCwsOnlyExtension(row.update_xml_url, row.crx_url)) {
    return c.redirect(`https://chromewebstore.google.com/detail/${id}`, 302);
  }

  const crxPath = `/api/extensions/crx/${id}.crx`;
  const safeName = escapeHtml(row.name);
  const safeVersion = escapeHtml(row.version);
  const safeId = escapeHtml(row.id);
  const safeDescription = row.description ? escapeHtml(row.description) : '';

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="dark">
  <meta http-equiv="refresh" content="0;url=${crxPath}">
  <title>Install ${safeName}</title>
</head>
<body bgcolor="#0b0f17" text="#e5e7eb" link="#60a5fa" vlink="#60a5fa">
  <main>
    <h1>Install ${safeName}</h1>
    <p>Version ${safeVersion} &middot; Extension ID <code>${safeId}</code></p>
    ${safeDescription ? `<p>${safeDescription}</p>` : ''}
    <p>Chrome should prompt you to add this extension automatically. If not, click below:</p>
    <p><a href="${crxPath}">Install ${safeName}</a></p>
  </main>
</body>
</html>
`;

  return c.body(html, 200, {
    'Content-Type': 'text/html; charset=utf-8',
  });
});
