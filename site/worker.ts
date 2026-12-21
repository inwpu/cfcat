interface KvPutOptions {
  expirationTtl?: number;
}

interface StatsKvNamespace {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: KvPutOptions): Promise<void>;
}

interface AssetsBinding {
  fetch(request: Request): Promise<Response>;
}

interface SiteEnv {
  ASSETS: AssetsBinding;
  STATS_KV?: StatsKvNamespace;
  STATS_SALT?: string;
}

interface StatsTotals {
  pv: number;
  uv: number;
}

const TOTALS_KEY = 'stats:totals';
const UV_TTL_SECONDS = 180 * 24 * 60 * 60;
const COOLDOWN_MS = 5_000;
const MAX_COOLDOWN_ENTRIES = 4_096;

const BOT_UA_RE =
  /bot|spider|crawl|slurp|bingpreview|facebookexternalhit|curl|wget|python-requests|go-http-client|headless/i;

const recentHits = new Map<string, number>();

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store, max-age=0',
      'x-content-type-options': 'nosniff',
    },
  });
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === '127.0.0.1' || lower === 'localhost' || lower === '[::1]' || lower === '::1';
}

function isAllowedSameOrigin(request: Request): boolean {
  const reqUrl = new URL(request.url);
  const secFetchSite = (request.headers.get('sec-fetch-site') || '').trim().toLowerCase();
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    return false;
  }

  const originHeader = (request.headers.get('origin') || '').trim();
  if (originHeader) {
    try {
      const parsedOrigin = new URL(originHeader);
      if (parsedOrigin.origin === reqUrl.origin) {
        return true;
      }
      if (isLoopbackHost(reqUrl.hostname) && isLoopbackHost(parsedOrigin.hostname)) {
        return true;
      }
    } catch {
      return false;
    }
    return false;
  }

  const refererHeader = (request.headers.get('referer') || '').trim();
  if (refererHeader) {
    try {
      const parsedReferer = new URL(refererHeader);
      if (parsedReferer.origin === reqUrl.origin) {
        return true;
      }
      if (isLoopbackHost(reqUrl.hostname) && isLoopbackHost(parsedReferer.hostname)) {
        return true;
      }
    } catch {
      return false;
    }
  }

  return false;
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function readTotals(kv: StatsKvNamespace): Promise<StatsTotals> {
  try {
    const raw = await kv.get(TOTALS_KEY);
    if (!raw) return { pv: 0, uv: 0 };
    const parsed = JSON.parse(raw) as Partial<StatsTotals>;
    const pv = typeof parsed.pv === 'number' && Number.isFinite(parsed.pv) && parsed.pv >= 0 ? Math.floor(parsed.pv) : 0;
    const uv = typeof parsed.uv === 'number' && Number.isFinite(parsed.uv) && parsed.uv >= 0 ? Math.floor(parsed.uv) : 0;
    return { pv, uv };
  } catch {
    return { pv: 0, uv: 0 };
  }
}

function recordCooldownHit(ipHash: string, now: number): boolean {
  const prev = recentHits.get(ipHash);
  if (prev !== undefined && now - prev < COOLDOWN_MS) {
    return false;
  }
  if (recentHits.size >= MAX_COOLDOWN_ENTRIES) {
    for (const [key, ts] of recentHits) {
      if (now - ts >= COOLDOWN_MS) {
        recentHits.delete(key);
      }
    }
    if (recentHits.size >= MAX_COOLDOWN_ENTRIES) {
      recentHits.clear();
    }
  }
  recentHits.set(ipHash, now);
  return true;
}

async function handleStatsApi(request: Request, env: SiteEnv): Promise<Response> {
  const method = request.method.toUpperCase();

  if (method === 'OPTIONS') {
    return new Response(null, {
      status: 204,
      headers: {
        allow: 'GET, POST, OPTIONS',
        'cache-control': 'no-store',
      },
    });
  }

  if (method === 'GET') {
    if (!env.STATS_KV) {
      return jsonResponse({ ok: true, pv: 0, uv: 0, live: false });
    }
    const totals = await readTotals(env.STATS_KV);
    return jsonResponse({ ok: true, pv: totals.pv, uv: totals.uv, live: true });
  }

  if (method === 'POST') {
    if (!isAllowedSameOrigin(request)) {
      return jsonResponse({ ok: false, error: 'Cross-origin request rejected' }, 403);
    }

    if (!env.STATS_KV) {
      return jsonResponse({ ok: true, pv: 0, uv: 0, live: false, counted: false });
    }

    const ua = (request.headers.get('user-agent') || '').trim();
    const totals = await readTotals(env.STATS_KV);

    if (!ua || BOT_UA_RE.test(ua)) {
      return jsonResponse({ ok: true, pv: totals.pv, uv: totals.uv, live: true, counted: false });
    }

    const ip =
      (request.headers.get('cf-connecting-ip') || '').trim() ||
      (request.headers.get('x-forwarded-for') || '').split(',')[0].trim() ||
      'unknown';
    const salt = (env.STATS_SALT || 'cfcat-site-stats-v1').trim();

    const ipHash = (await sha256Hex(`${salt}|ip|${ip}`)).slice(0, 16);
    if (!recordCooldownHit(ipHash, Date.now())) {
      return jsonResponse({ ok: true, pv: totals.pv, uv: totals.uv, live: true, counted: false });
    }

    const visitorHash = (await sha256Hex(`${salt}|uv|${ip}|${ua}`)).slice(0, 16);
    const uvKey = `uv:${visitorHash}`;
    const existingUv = await env.STATS_KV.get(uvKey);

    let isNewVisitor = false;
    if (!existingUv) {
      await env.STATS_KV.put(uvKey, '1', { expirationTtl: UV_TTL_SECONDS });
      isNewVisitor = true;
    }

    const nextTotals: StatsTotals = {
      pv: totals.pv + 1,
      uv: totals.uv + (isNewVisitor ? 1 : 0),
    };
    await env.STATS_KV.put(TOTALS_KEY, JSON.stringify(nextTotals));

    return jsonResponse({
      ok: true,
      pv: nextTotals.pv,
      uv: nextTotals.uv,
      live: true,
      counted: true,
    });
  }

  return jsonResponse({ ok: false, error: 'Method not allowed' }, 405);
}

export default {
  async fetch(request: Request, env: SiteEnv): Promise<Response> {
    try {
      const url = new URL(request.url);
      if (url.pathname === '/api/stats') {
        return await handleStatsApi(request, env);
      }

      if (!env.ASSETS) {
        return jsonResponse({ ok: false, error: 'Static assets binding unavailable' }, 404);
      }
      const assetRes = await env.ASSETS.fetch(request);
      if (assetRes.status === 404 && (request.method === 'GET' || request.method === 'HEAD')) {
        const indexUrl = new URL('/index.html', url.origin);
        return await env.ASSETS.fetch(new Request(indexUrl.toString(), request));
      }
      return assetRes;
    } catch {
      return jsonResponse({ ok: false, error: 'Internal site error' }, 500);
    }
  },
};
