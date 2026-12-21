import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { DEFAULT_ENDPOINTS, parseEndpointsText } from '../shared/endpoints.ts';
import {
  buildBase64Sub,
  buildClashYaml,
  buildSingboxJson,
  buildSubscriptionBundle,
  decodeStatelessSub,
  normalizeEchConfig,
  normalizeHost,
  normalizeUuid,
  normalizeWsPath,
} from '../shared/subscription.ts';
import type { EchConfig, EndpointEntry } from '../shared/types.ts';
import {
  bindCustomDomainToPages,
  CloudflareApiError,
  deployViaApi,
  diagnoseDomainHealth,
  hotUpdateKvViaApi,
  inspectCloudflareToken,
  recoverProjectViaApi,
} from './cloudflare.ts';
import { autoHuntProxyIps, screenProxyIpCandidates } from './screener.ts';
import {
  checkRateLimit,
  isAllowedHostname,
  isAllowedLocalHostHeader,
  isAllowedProbeTarget,
  isCloudflareEdgeRuntime,
  sanitizeErrorMessage,
} from './security.ts';
import { type ProbeTarget, testNodesWithConcurrency } from './tester.ts';
import {
  deployWorkerViaWrangler,
  getWranglerStatus,
  hotUpdateViaWrangler,
  wranglerKvGetMeta,
} from './wranglerBridge.ts';

export const apiApp = new Hono();

const MAX_POST_BODY_BYTES = 256 * 1024; // 256 KB
const parsedBodyCache = new WeakMap<Request, Record<string, unknown>>();

class PayloadTooLargeError extends Error {
  constructor() {
    super('Payload Too Large (max 256 KB)');
    this.name = 'PayloadTooLargeError';
  }
}

async function readRequestBodyWithLimit(req: Request, maxBytes: number): Promise<Uint8Array> {
  const clHeader = req.headers.get('content-length');
  if (clHeader !== null) {
    const cl = Number(clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      throw new PayloadTooLargeError();
    }
  }
  const body = req.body;
  if (!body) return new Uint8Array(0);

  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore cancel errors
        }
        throw new PayloadTooLargeError();
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function getParsedBody<T = Record<string, unknown>>(req: Request): T {
  return (parsedBodyCache.get(req) || {}) as T;
}

function resolvePublicOrigin(reqUrl: string, headers: Headers): string {
  if (isCloudflareEdgeRuntime()) {
    const fwdHost = headers.get('x-forwarded-host');
    const fwdProto = headers.get('x-forwarded-proto') || 'https';
    if (fwdHost) return `${fwdProto}://${fwdHost}`;
  }
  return new URL(reqUrl).origin;
}

function getClientIp(headers: Headers): string {
  return headers.get('cf-connecting-ip') || headers.get('x-forwarded-for')?.split(',')[0]?.trim() || 'local';
}

// Strict DNS-Rebinding Host header guard in local Node mode
apiApp.use('*', async (c, next) => {
  if (!isCloudflareEdgeRuntime() && process.env.CFCAT_ALLOW_NON_LOOPBACK !== '1') {
    let fallbackHost = '';
    try {
      fallbackHost = new URL(c.req.url).host;
    } catch {
      fallbackHost = '';
    }
    const rawHost = c.req.header('host') ?? fallbackHost;
    if (!isAllowedLocalHostHeader(rawHost)) {
      return c.json({ ok: false, error: 'Forbidden host header' }, 403);
    }
  }
  await next();
});

apiApp.use('/api/*', async (c, next) => {
  await next();
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('Referrer-Policy', 'no-referrer');
  c.header('Cache-Control', 'no-store');
});

// Strict Sec-Fetch-Site guard on /api/* (blocks cross-site GET and POST)
apiApp.use('/api/*', async (c, next) => {
  const fetchSite = (c.req.header('sec-fetch-site') || '').trim().toLowerCase();
  if (fetchSite === 'cross-site') {
    return c.json({ ok: false, error: 'Cross-site request rejected' }, 403);
  }
  await next();
});

apiApp.use(
  '/api/*',
  cors({
    origin: (reqOrigin, c) => {
      if (!reqOrigin) return '';
      try {
        const current = resolvePublicOrigin(c.req.url, c.req.raw.headers);
        if (reqOrigin === current) return reqOrigin;
        const parsed = new URL(reqOrigin);
        if (
          parsed.hostname === '127.0.0.1' ||
          parsed.hostname === 'localhost' ||
          parsed.hostname === '[::1]'
        ) {
          return reqOrigin;
        }
      } catch {
        // reject
      }
      return '';
    },
  })
);

// Same-origin / localhost CSRF guard on POST API routes
apiApp.use('/api/*', async (c, next) => {
  if (c.req.method === 'POST') {
    const origin = c.req.header('origin');
    if (origin) {
      const current = resolvePublicOrigin(c.req.url, c.req.raw.headers);
      let ok = origin === current;
      if (!ok) {
        try {
          const u = new URL(origin);
          ok = u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]';
        } catch {
          ok = false;
        }
      }
      if (!ok) {
        return c.json({ ok: false, error: 'Cross-origin POST rejected' }, 403);
      }
    }
  }
  await next();
});

// Hard 256 KB streaming body limit + strict JSON parsing on all POST routes
apiApp.use('*', async (c, next) => {
  if (c.req.method === 'POST') {
    let rawBytes: Uint8Array;
    try {
      rawBytes = await readRequestBodyWithLimit(c.req.raw, MAX_POST_BODY_BYTES);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return c.json({ ok: false, error: 'Payload Too Large (max 256 KB)' }, 413);
      }
      return c.json({ ok: false, error: 'Failed to read request body' }, 400);
    }

    const text = new TextDecoder().decode(rawBytes);
    if (text.trim() === '') {
      parsedBodyCache.set(c.req.raw, {});
    } else {
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        return c.json({ ok: false, error: 'Invalid JSON request body' }, 400);
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return c.json({ ok: false, error: 'Request body must be a JSON object' }, 400);
      }
      parsedBodyCache.set(c.req.raw, parsed as Record<string, unknown>);
    }
  }
  await next();
});

apiApp.onError((err, c) => {
  if (err instanceof CloudflareApiError) {
    const status = err.status >= 400 && err.status < 600 ? (err.status as 400) : 400;
    return c.json({ ok: false, error: sanitizeErrorMessage(err.message), code: err.code }, status);
  }
  return c.json({ ok: false, error: sanitizeErrorMessage(err, 'Internal server error') }, 400);
});

apiApp.get('/api/health', (c) => {
  return c.json({
    ok: true,
    service: 'cfcat-studio',
    version: '1.0.0',
    runtime: isCloudflareEdgeRuntime() ? 'cloudflare-edge' : 'local-node',
    defaultEndpoints: DEFAULT_ENDPOINTS.length,
  });
});

// ---- Local Wrangler Zero-Token Endpoints ----

apiApp.get('/api/wrangler/status', async (c) => {
  const force = c.req.query('refresh') === '1';
  const status = await getWranglerStatus(force);
  return c.json({ ok: true, data: status });
});

apiApp.post('/api/wrangler/deploy', async (c) => {
  const body = getParsedBody<Record<string, unknown>>(c.req.raw);
  const origin = resolvePublicOrigin(c.req.url, c.req.raw.headers);
  const data = await deployWorkerViaWrangler({
    workerName: typeof body.workerName === 'string' ? body.workerName : undefined,
    uuid: typeof body.uuid === 'string' ? body.uuid : undefined,
    adminPassword: typeof body.adminPassword === 'string' ? body.adminPassword : undefined,
    adminPath: typeof body.adminPath === 'string' ? body.adminPath : undefined,
    subToken: typeof body.subToken === 'string' ? body.subToken : undefined,
    subEnabled: typeof body.subEnabled === 'boolean' ? body.subEnabled : undefined,
    tunnelEnabled: typeof body.tunnelEnabled === 'boolean' ? body.tunnelEnabled : undefined,
    allowedCountries:
      typeof body.allowedCountries === 'string' || Array.isArray(body.allowedCountries)
        ? (body.allowedCountries as string | string[])
        : undefined,
    allowedIps:
      typeof body.allowedIps === 'string' || Array.isArray(body.allowedIps)
        ? (body.allowedIps as string | string[])
        : undefined,
    wsPath: typeof body.wsPath === 'string' ? body.wsPath : undefined,
    strictWsPath: typeof body.strictWsPath === 'boolean' ? body.strictWsPath : undefined,
    proxyIp: typeof body.proxyIp === 'string' ? body.proxyIp : undefined,
    outboundProxy: typeof body.outboundProxy === 'string' ? body.outboundProxy : undefined,
    disguiseUrl: typeof body.disguiseUrl === 'string' ? body.disguiseUrl : undefined,
    nodePrefix: typeof body.nodePrefix === 'string' ? body.nodePrefix : undefined,
    ech: (body.ech as Partial<EchConfig> | undefined) || undefined,
    studioOrigin: origin,
  });
  return c.json({ ok: true, data });
});

apiApp.post('/api/wrangler/load-kv', async (c) => {
  const body = getParsedBody<{ kvNamespaceId?: string; host?: string }>(c.req.raw);
  if (!body.kvNamespaceId) return c.json({ ok: false, error: 'Missing kvNamespaceId' }, 400);
  const meta = await wranglerKvGetMeta(body.kvNamespaceId);
  if (!meta?.uuid) return c.json({ ok: false, error: 'No CFcat metadata found in this KV namespace' }, 404);
  const host = body.host?.trim() || meta.custom_domain || `${meta.project_name || 'cfcat'}.workers.dev`;
  const origin = resolvePublicOrigin(c.req.url, c.req.raw.headers);
  const subscription = buildSubscriptionBundle({
    host,
    uuid: meta.uuid,
    subToken: meta.sub_token || undefined,
    adminPath: meta.admin_path || undefined,
    wsPath: meta.ws_path || '/',
    nodePrefix: meta.node_prefix || 'CFcat',
    endpoints: meta.endpoints?.length ? meta.endpoints : DEFAULT_ENDPOINTS,
    ech: meta.ech,
    studioOrigin: origin,
  });
  return c.json({ ok: true, data: { meta, host, subscription } });
});

// ---- Scoped Cloudflare API Token Endpoints ----

apiApp.post('/api/verify-token', async (c) => {
  const body = getParsedBody<{ token?: string }>(c.req.raw);
  const data = await inspectCloudflareToken(body.token || '');
  return c.json({ ok: true, data });
});

apiApp.post('/api/deploy', async (c) => {
  const ip = getClientIp(c.req.raw.headers);
  if (!checkRateLimit(`deploy:${ip}`, 15)) {
    return c.json({ ok: false, error: 'Rate limit exceeded. Retry in 1 minute.' }, 429);
  }
  const body = getParsedBody<Record<string, unknown>>(c.req.raw);
  const origin = resolvePublicOrigin(c.req.url, c.req.raw.headers);
  const target = body.target === 'pages' ? 'pages' : 'worker';

  const data = await deployViaApi({
    token: String(body.token || ''),
    accountId: typeof body.accountId === 'string' ? body.accountId : undefined,
    target,
    projectName: typeof body.projectName === 'string' ? body.projectName : undefined,
    uuid: typeof body.uuid === 'string' ? body.uuid : undefined,
    adminPassword: typeof body.adminPassword === 'string' ? body.adminPassword : undefined,
    adminPath: typeof body.adminPath === 'string' ? body.adminPath : undefined,
    subToken: typeof body.subToken === 'string' ? body.subToken : undefined,
    subEnabled: typeof body.subEnabled === 'boolean' ? body.subEnabled : undefined,
    tunnelEnabled: typeof body.tunnelEnabled === 'boolean' ? body.tunnelEnabled : undefined,
    allowedCountries:
      typeof body.allowedCountries === 'string' || Array.isArray(body.allowedCountries)
        ? (body.allowedCountries as string | string[])
        : undefined,
    allowedIps:
      typeof body.allowedIps === 'string' || Array.isArray(body.allowedIps)
        ? (body.allowedIps as string | string[])
        : undefined,
    wsPath: typeof body.wsPath === 'string' ? body.wsPath : undefined,
    strictWsPath: typeof body.strictWsPath === 'boolean' ? body.strictWsPath : undefined,
    proxyIp: typeof body.proxyIp === 'string' ? body.proxyIp : undefined,
    outboundProxy: typeof body.outboundProxy === 'string' ? body.outboundProxy : undefined,
    disguiseUrl: typeof body.disguiseUrl === 'string' ? body.disguiseUrl : undefined,
    nodePrefix: typeof body.nodePrefix === 'string' ? body.nodePrefix : undefined,
    ech: (body.ech as Partial<EchConfig> | undefined) || undefined,
    customDomain: typeof body.customDomain === 'string' ? body.customDomain : undefined,
    zoneRoot: typeof body.zoneRoot === 'string' ? body.zoneRoot : undefined,
    studioOrigin: origin,
  });
  return c.json({ ok: true, data });
});

apiApp.post('/api/recover', async (c) => {
  const body = getParsedBody<{
    token?: string;
    accountId?: string;
    target?: 'worker' | 'pages';
    projectName?: string;
  }>(c.req.raw);
  if (!body.accountId || !body.projectName) {
    return c.json({ ok: false, error: 'Missing accountId or projectName' }, 400);
  }
  const origin = resolvePublicOrigin(c.req.url, c.req.raw.headers);
  const data = await recoverProjectViaApi({
    token: body.token || '',
    accountId: body.accountId,
    target: body.target === 'pages' ? 'pages' : 'worker',
    projectName: body.projectName,
    studioOrigin: origin,
  });
  return c.json({ ok: true, data });
});

// ---- Zero-Redeploy Workers KV Hot-Update (Supports BOTH Wrangler & Token) ----

apiApp.post('/api/kv-update', async (c) => {
  const body = getParsedBody<Record<string, unknown>>(c.req.raw);
  const origin = resolvePublicOrigin(c.req.url, c.req.raw.headers);

  let endpoints: EndpointEntry[] | undefined;
  if (typeof body.endpointsText === 'string' && body.endpointsText.trim()) {
    endpoints = parseEndpointsText(body.endpointsText);
  } else if (Array.isArray(body.endpoints) && body.endpoints.length > 0) {
    endpoints = (body.endpoints as Array<Record<string, unknown>>)
      .filter((e) => typeof (e.host || e.server) === 'string')
      .map((e, idx) => ({
        host: String(e.host || e.server).trim(),
        port: Number(e.port) || 443,
        label: String(e.label || `Fast-${String(idx + 1).padStart(2, '0')}`).trim(),
        region: String(e.region || 'Verified').trim(),
        tls: e.tls !== false,
      }));
  }

  const allowedCountries =
    typeof body.allowedCountries === 'string' || Array.isArray(body.allowedCountries)
      ? (body.allowedCountries as string | string[])
      : undefined;
  const allowedIps =
    typeof body.allowedIps === 'string' || Array.isArray(body.allowedIps)
      ? (body.allowedIps as string | string[])
      : undefined;

  if (body.useWrangler === true) {
    const data = await hotUpdateViaWrangler({
      kvNamespaceId: String(body.kvNamespaceId || ''),
      host: String(body.host || ''),
      proxyIp: typeof body.proxyIp === 'string' ? body.proxyIp : undefined,
      outboundProxy: typeof body.outboundProxy === 'string' ? body.outboundProxy : undefined,
      wsPath: typeof body.wsPath === 'string' ? body.wsPath : undefined,
      strictWsPath: typeof body.strictWsPath === 'boolean' ? body.strictWsPath : undefined,
      disguiseUrl: typeof body.disguiseUrl === 'string' ? body.disguiseUrl : undefined,
      nodePrefix: typeof body.nodePrefix === 'string' ? body.nodePrefix : undefined,
      tunnelEnabled: typeof body.tunnelEnabled === 'boolean' ? body.tunnelEnabled : undefined,
      subEnabled: typeof body.subEnabled === 'boolean' ? body.subEnabled : undefined,
      subToken: typeof body.subToken === 'string' ? body.subToken : undefined,
      adminPath: typeof body.adminPath === 'string' ? body.adminPath : undefined,
      allowedCountries,
      allowedIps,
      ech: (body.ech as Partial<EchConfig> | undefined) || undefined,
      endpoints,
      studioOrigin: origin,
    });
    return c.json({ ok: true, data });
  }

  const data = await hotUpdateKvViaApi({
    token: String(body.token || ''),
    accountId: String(body.accountId || ''),
    projectName: String(body.projectName || ''),
    kvNamespaceId: typeof body.kvNamespaceId === 'string' ? body.kvNamespaceId : undefined,
    proxyIp: typeof body.proxyIp === 'string' ? body.proxyIp : undefined,
    outboundProxy: typeof body.outboundProxy === 'string' ? body.outboundProxy : undefined,
    wsPath: typeof body.wsPath === 'string' ? body.wsPath : undefined,
    strictWsPath: typeof body.strictWsPath === 'boolean' ? body.strictWsPath : undefined,
    disguiseUrl: typeof body.disguiseUrl === 'string' ? body.disguiseUrl : undefined,
    nodePrefix: typeof body.nodePrefix === 'string' ? body.nodePrefix : undefined,
    tunnelEnabled: typeof body.tunnelEnabled === 'boolean' ? body.tunnelEnabled : undefined,
    subEnabled: typeof body.subEnabled === 'boolean' ? body.subEnabled : undefined,
    subToken: typeof body.subToken === 'string' ? body.subToken : undefined,
    adminPath: typeof body.adminPath === 'string' ? body.adminPath : undefined,
    allowedCountries,
    allowedIps,
    ech: (body.ech as Partial<EchConfig> | undefined) || undefined,
    endpoints,
    studioOrigin: origin,
  });
  return c.json({ ok: true, data });
});

// ---- Custom Domain Lifecycle & SNI/ECH Health ----

apiApp.post('/api/bind-domain', async (c) => {
  const body = getParsedBody<{
    token?: string;
    accountId?: string;
    projectName?: string;
    pagesDevDomain?: string;
    hostname?: string;
    zoneRoot?: string;
    kvNamespaceId?: string;
    uuid?: string;
    subToken?: string;
    adminPath?: string;
    wsPath?: string;
    nodePrefix?: string;
    ech?: Partial<EchConfig>;
  }>(c.req.raw);
  if (!body.accountId || !body.projectName || !body.hostname) {
    return c.json({ ok: false, error: 'Missing accountId, projectName, or hostname' }, 400);
  }
  const binding = await bindCustomDomainToPages({
    token: body.token || '',
    accountId: body.accountId,
    projectName: body.projectName,
    pagesDevDomain: body.pagesDevDomain || `${body.projectName}.pages.dev`,
    rawHostname: body.hostname,
    explicitZoneRoot: body.zoneRoot,
    kvNamespaceId: body.kvNamespaceId,
  });

  let subscription = null;
  if (binding.bound && body.uuid) {
    subscription = buildSubscriptionBundle({
      host: binding.hostname,
      uuid: body.uuid,
      subToken: body.subToken || undefined,
      adminPath: body.adminPath || undefined,
      wsPath: body.wsPath || '/',
      nodePrefix: body.nodePrefix || 'CFcat',
      ech: body.ech,
      studioOrigin: resolvePublicOrigin(c.req.url, c.req.raw.headers),
    });
  }
  return c.json({ ok: true, data: { domainBinding: binding, subscription } });
});

apiApp.post('/api/check-domain', async (c) => {
  const body = getParsedBody<{
    host?: string;
    token?: string;
    accountId?: string;
    projectName?: string;
    retryValidation?: boolean;
  }>(c.req.raw);
  if (!body.host?.trim()) return c.json({ ok: false, error: 'Missing host' }, 400);
  const data = await diagnoseDomainHealth({
    host: body.host.trim(),
    token: body.token,
    accountId: body.accountId,
    projectName: body.projectName,
    retryValidation: Boolean(body.retryValidation),
  });
  return c.json({ ok: true, data });
});

// ---- ProxyIP Residential Hunter & Manual Screener ----

apiApp.post('/api/proxyip/hunt', async (c) => {
  const ip = getClientIp(c.req.raw.headers);
  if (!checkRateLimit(`hunt:${ip}`, 10)) {
    return c.json({ ok: false, error: 'Too many hunt requests; wait 1 minute.' }, 429);
  }
  const body = getParsedBody<{
    region?: string;
    customFeedUrl?: string;
  }>(c.req.raw);
  const data = await autoHuntProxyIps({
    region: body.region || 'ALL',
    customFeedUrl: body.customFeedUrl || '',
  });
  return c.json({ ok: true, data });
});

apiApp.post('/api/proxyip/screen', async (c) => {
  const ip = getClientIp(c.req.raw.headers);
  if (!checkRateLimit(`screen:${ip}`, 15)) {
    return c.json({ ok: false, error: 'Too many screen requests; wait 1 minute.' }, 429);
  }
  const body = getParsedBody<{ candidatesText?: string }>(c.req.raw);
  const data = await screenProxyIpCandidates(body.candidatesText || '');
  return c.json({ ok: true, data });
});

// ---- Real E2E VLESS+WS+TLS Probing ----

apiApp.post('/api/probe-nodes', async (c) => {
  if (isCloudflareEdgeRuntime()) {
    return c.json(
      { ok: false, error: 'Real E2E VLESS probing requires running CFcat Studio locally on Node.js.' },
      400
    );
  }
  const ip = getClientIp(c.req.raw.headers);
  if (!checkRateLimit(`probe:${ip}`, 25)) {
    return c.json({ ok: false, error: 'Probe rate limit reached; wait briefly.' }, 429);
  }

  const body = getParsedBody<{
    host?: string;
    uuid?: string;
    wsPath?: string;
    nodes?: Array<{ id?: number; label?: string; server?: string; port?: number; tls?: boolean }>;
  }>(c.req.raw);

  if (!body.host || !body.uuid) {
    return c.json({ ok: false, error: 'Missing host or uuid' }, 400);
  }
  const host = normalizeHost(body.host);
  const uuid = normalizeUuid(body.uuid);
  const wsPath = normalizeWsPath(body.wsPath || '/');
  if (!isAllowedHostname(host)) {
    return c.json({ ok: false, error: 'Host blocked by security policy' }, 400);
  }

  let targets: ProbeTarget[] = [];
  if (Array.isArray(body.nodes) && body.nodes.length > 0) {
    targets = body.nodes
      .filter((n) => n && typeof n.server === 'string' && isAllowedProbeTarget(n.server.trim(), Number(n.port || 443)))
      .slice(0, 32)
      .map((n, idx) => ({
        id: n.id ?? idx + 1,
        label: String(n.label || `Node-${idx + 1}`),
        server: String(n.server).trim(),
        port: Number(n.port || 443),
        tls: n.tls !== false,
      }));
  } else {
    targets = [
      { id: 1, label: 'Direct Origin', server: host, port: 443, tls: true },
      ...DEFAULT_ENDPOINTS.slice(0, 20).map((ep, idx) => ({
        id: idx + 2,
        label: ep.label,
        server: ep.host,
        port: ep.port,
        tls: ep.tls !== false,
      })),
    ];
  }

  const results = await testNodesWithConcurrency(targets, host, uuid, wsPath, 5);
  results.sort((a, b) => {
    if (a.ok !== b.ok) return a.ok ? -1 : 1;
    return (a.latencyMs ?? 999999) - (b.latencyMs ?? 999999);
  });

  return c.json({
    ok: true,
    data: {
      host,
      tested: results.length,
      reachable: results.filter((r) => r.ok).length,
      echFallbackCount: results.filter((r) => r.ok && r.mode === 'ech').length,
      results,
    },
  });
});

// ---- Offline Quick Sub & Stateless Subscription Endpoint ----

apiApp.post('/api/quick-sub', async (c) => {
  const body = getParsedBody<{
    host?: string;
    uuid?: string;
    subToken?: string;
    adminPath?: string;
    wsPath?: string;
    nodePrefix?: string;
    ech?: Partial<EchConfig>;
    endpointsText?: string;
  }>(c.req.raw);
  const customEndpoints = body.endpointsText?.trim() ? parseEndpointsText(body.endpointsText) : undefined;
  const origin = resolvePublicOrigin(c.req.url, c.req.raw.headers);
  const subscription = buildSubscriptionBundle({
    host: body.host || '',
    uuid: body.uuid || '',
    subToken: body.subToken || undefined,
    adminPath: body.adminPath || undefined,
    wsPath: body.wsPath || '/',
    nodePrefix: body.nodePrefix || 'CFcat',
    ech: normalizeEchConfig(body.ech),
    endpoints: customEndpoints?.length ? customEndpoints : DEFAULT_ENDPOINTS,
    studioOrigin: origin,
  });
  return c.json({ ok: true, data: { subscription } });
});

apiApp.get('/api/sub', (c) => {
  const encoded = c.req.query('c') || '';
  const target = (c.req.query('target') || 'base64').toLowerCase();
  const payload = decodeStatelessSub(encoded);
  const params = {
    host: payload.h,
    uuid: payload.u,
    wsPath: payload.p,
    nodePrefix: payload.n,
    ech: { enabled: payload.e !== 0 },
  };
  if (target === 'clash') {
    return c.text(buildClashYaml(params), 200, {
      'Content-Type': 'text/yaml; charset=utf-8',
      'Content-Disposition': 'attachment; filename="cfcat-clash.yaml"',
    });
  }
  if (target === 'singbox' || target === 'sing-box') {
    return c.text(buildSingboxJson(params), 200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': 'attachment; filename="cfcat-singbox.json"',
    });
  }
  return c.text(buildBase64Sub(params), 200, {
    'Content-Type': 'text/plain; charset=utf-8',
  });
});
