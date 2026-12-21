/**
 * 2-Stage Automated Residential ProxyIP Harvester & Real Cloudflare TLS Reverse-Proxy Verifier.
 * - Stage 1: Harvests live community DoH DNS pools + GitHub raw feeds, then runs batch
 *   ASN/ISP/hosting/proxy coarse screening (~98% datacenter elimination in 1-2s).
 * - Stage 2: Connects over TLS with SNI `speed.cloudflare.com` to `/cdn-cgi/trace`, verifies
 *   genuine third-party reverse proxy (`trace_ip !== caller_ip`), double-checks exit IP via
 *   `api.ipquery.io` + local reverse DNS PTR, and classifies residential confidence.
 */
import type { ProxyIpGrade, ProxyIpResult } from '../shared/types.ts';
import {
  createSafeDnsLookup,
  isAllowedHostname,
  isAllowedProxyCandidatePort,
  isCloudflareEdgeRuntime,
  isPublicRoutableIp,
} from './security.ts';

export const REGION_LABELS: Record<string, string> = {
  ALL: 'All Regions',
  HK: 'Hong Kong',
  TW: 'Taiwan',
  JP: 'Japan',
  SG: 'Singapore',
  KR: 'Korea',
  US: 'United States',
  EU: 'Europe',
};

const EU_COUNTRIES = new Set([
  'DE', 'GB', 'UK', 'FR', 'NL', 'CH', 'SE', 'IT', 'ES', 'PL', 'FI', 'NO', 'IE', 'AT', 'BE', 'DK',
]);

const RESIDENTIAL_PTR_PATTERNS = [
  /\.sbcglobal\.net$/, /\.comcast\.net$/, /\.res\.spectrum\.com$/, /\.rr\.com$/,
  /\.verizon\.net$/, /\.cox\.net$/, /\.centurylink\.net$/, /\.frontiernet\.net$/,
  /\.att\.net$/, /\.googlefiber\.net$/, /\.optimum\.net$/, /\.charter\.com$/,
  /\.bbtec\.net$/, /\.ocn\.ne\.jp$/, /\.home\.ne\.jp$/, /\.so-net\.ne\.jp$/,
  /\.iij\.ad\.jp$/, /\.flets-east\.jp$/, /\.flets-west\.jp$/, /\.biglobe\.ne\.jp$/,
  /\.btcentralplus\.com$/, /\.virginm\.net$/, /\.zen\.co\.uk$/, /\.skybroadband\.com$/,
  /\.t-ipconnect\.de$/, /\.vodafone\.de$/, /\.proxad\.net$/, /\.orange\.fr$/,
  /\.telus\.net$/, /\.rogers\.com$/, /\.bell\.ca$/, /\.hinet\.net$/,
  /\.seed\.net\.tw$/, /\.tfn\.net\.tw$/, /\.netvigator\.com$/, /\.hkbn\.net$/,
  /\.hkcable\.com\.hk$/, /\.hgc\.com\.hk$/, /\.singnet\.com\.sg$/, /\.starhub\.net\.sg$/,
  /\.m1net\.com\.sg$/, /\.myrepublic\.com\.sg$/, /\.kornet\.net$/, /\.skbroadband\.com$/,
  /\.uplus\.co\.kr$/, /\.telstra\.net$/, /\.aussiebb\.net$/, /\.kpn\.net$/, /\.ziggo\.nl$/,
];

const DATACENTER_PTR_PATTERNS = [
  /amazonaws\.com$/, /googleusercontent\.com$/, /digitalocean\.com$/, /vultr\.com$/,
  /linode\.com$/, /hetzner\./, /ovh\.(net|com)$/, /contabo\./, /oraclecloud\.com$/,
  /azure\.com$/, /cloudflare\.com$/, /choopa\.net$/, /scaleway\.com$/, /m247\./,
  /datacamp\.co\.uk$/, /upcloud\.host$/, /leaseweb\./,
];

const DATACENTER_ORG_KEYWORDS = [
  'amazon', 'aws', 'google cloud', 'digitalocean', 'vultr', 'linode', 'akamai connected cloud',
  'hetzner', 'ovh', 'oracle', 'microsoft', 'azure', 'choopa', 'contabo', 'scaleway', 'm247',
  'datacamp', 'leaseweb', 'psychz', 'kamatera', 'cloudflare', 'alibaba', 'tencent',
  'huawei cloud', 'datacenter', 'data center', 'hosting', 'server', 'vps', 'cloud',
];

const PUBLIC_DOH_POOLS: Record<string, Array<[string, string]>> = {
  HK: [
    ['ProxyIP.HK.CMLiussss.net', 'HK DoH Pool'],
    ['proxyip.hk.fxxk.dedyn.io', 'HK Community Pool'],
  ],
  TW: [['ProxyIP.TW.CMLiussss.net', 'TW DoH Pool']],
  JP: [
    ['ProxyIP.JP.CMLiussss.net', 'JP DoH Pool'],
    ['proxyip.jp.fxxk.dedyn.io', 'JP Community Pool'],
  ],
  SG: [['ProxyIP.SG.CMLiussss.net', 'SG DoH Pool']],
  KR: [['ProxyIP.KR.CMLiussss.net', 'KR DoH Pool']],
  US: [['ProxyIP.US.CMLiussss.net', 'US DoH Pool']],
  EU: [
    ['ProxyIP.DE.CMLiussss.net', 'DE DoH Pool'],
    ['ProxyIP.GB.CMLiussss.net', 'GB DoH Pool'],
    ['ProxyIP.FR.CMLiussss.net', 'FR DoH Pool'],
    ['ProxyIP.NL.CMLiussss.net', 'NL DoH Pool'],
  ],
  GLOBAL: [
    ['ProxyIP.CMLiussss.net', 'Global DoH Pool'],
    ['proxyip.fxxk.dedyn.io', 'Global Community Pool'],
  ],
};

const PUBLIC_RAW_FEEDS: Record<string, Array<[string, string]>> = {
  HK: [['https://raw.githubusercontent.com/lioil522/CF-Workers-ip/main/hk-proxyip.txt', 'GitHub HK Feed']],
  TW: [['https://raw.githubusercontent.com/lioil522/CF-Workers-ip/main/tw-proxyip.txt', 'GitHub TW Feed']],
  US: [['https://raw.githubusercontent.com/lioil522/CF-Workers-ip/main/us-proxyip.txt', 'GitHub US Feed']],
  GLOBAL: [['https://raw.githubusercontent.com/ymyuuu/IPDB/main/BestProxy/proxy.txt', 'GitHub BestProxy Feed']],
};

export interface CandidateItem {
  raw: string;
  host: string;
  port: number;
  remark: string;
  source: string;
}

interface IpMeta {
  country?: string;
  countryCode?: string;
  city?: string;
  isp?: string;
  org?: string;
  asn?: string;
  hosting?: boolean | null;
  proxy?: boolean | null;
  mobile?: boolean | null;
  reverse?: string;
  lookupError?: string;
}

const MAX_CANDIDATES_RAW_BYTES = 131_072; // 128 KB

export async function readTextWithLimit(resp: Response, maxBytes = 262_144): Promise<string> {
  if (!resp.body) {
    return (await resp.text()).slice(0, maxBytes);
  }
  const reader = resp.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let totalBytes = 0;
  let out = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const remaining = maxBytes - totalBytes;
      if (value.byteLength >= remaining) {
        out += decoder.decode(value.subarray(0, remaining), { stream: false });
        try {
          await reader.cancel();
        } catch {
          // ignore cancel errors
        }
        return out;
      }
      totalBytes += value.byteLength;
      out += decoder.decode(value, { stream: true });
    }
    out += decoder.decode();
    return out;
  } finally {
    reader.releaseLock();
  }
}

export function parseCandidatesText(
  rawText: string,
  maxItems = 80,
  sourceLabel = ''
): CandidateItem[] {
  const bounded = String(rawText || '').slice(0, MAX_CANDIDATES_RAW_BYTES);
  const items: CandidateItem[] = [];
  const seen = new Set<string>();

  for (const rawLine of bounded.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('<')) continue;
    let remark = '';
    const hashIdx = line.indexOf('#');
    if (hashIdx >= 0) {
      remark = line.slice(hashIdx + 1).trim();
      line = line.slice(0, hashIdx).trim();
    }
    if (!line) continue;

    const parts = line.split(/\s+/);
    let addr = parts[0];
    let port = 443;
    if (parts.length >= 2 && /^\d+$/.test(parts[1])) {
      const p = Number(parts[1]);
      if (isAllowedProxyCandidatePort(p)) port = p;
    } else if (addr.startsWith('[') && addr.includes(']:')) {
      const idx = addr.lastIndexOf(']:');
      const p = Number(addr.slice(idx + 2));
      if (isAllowedProxyCandidatePort(p)) {
        addr = addr.slice(1, idx);
        port = p;
      }
    } else if (addr.includes(':') && !addr.endsWith(']') && addr.indexOf(':') === addr.lastIndexOf(':')) {
      const [h, pStr] = addr.split(':');
      const p = Number(pStr);
      if (isAllowedProxyCandidatePort(p)) {
        addr = h;
        port = p;
      }
    }

    addr = addr.replace(/^\[|\]$/g, '').trim();
    if (!addr || !isAllowedHostname(addr)) continue;

    const key = `${addr.toLowerCase()}:${port}`;
    if (seen.has(key)) continue;
    seen.add(key);

    items.push({
      raw: `${addr}:${port}`,
      host: addr,
      port,
      remark: remark || sourceLabel,
      source: sourceLabel,
    });
    if (items.length >= maxItems) break;
  }
  return items;
}

async function fetchWithTimeout(url: string, init: RequestInit = {}, timeoutMs = 5500): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function resolveDohARecords(domain: string): Promise<string[]> {
  const urls = [
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A`,
    `https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`,
  ];
  for (const url of urls) {
    try {
      const resp = await fetchWithTimeout(
        url,
        { headers: { Accept: 'application/dns-json', 'User-Agent': 'cfcat/1.0' } },
        5000
      );
      if (!resp.ok) continue;
      const data = (await resp.json()) as { Answer?: Array<{ type: number; data: string }> };
      const ips = (data.Answer || [])
        .filter((a) => a.type === 1 && isPublicRoutableIp(String(a.data || '').trim()))
        .map((a) => String(a.data).trim());
      if (ips.length > 0) return Array.from(new Set(ips));
    } catch {
      // try fallback
    }
  }
  return [];
}

async function fetchRawFeed(url: string, label: string, maxItems = 200): Promise<CandidateItem[]> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return [];
  }
  if (parsed.protocol !== 'https:' || !isAllowedHostname(parsed.hostname)) return [];

  if (!isCloudflareEdgeRuntime()) {
    try {
      const dnsMod = (await import(/* @vite-ignore */ 'node:dns')) as typeof import('node:dns');
      const res = await dnsMod.promises.lookup(parsed.hostname);
      if (!isPublicRoutableIp(res.address)) {
        // Local TUN/Fake-IP proxies often return 198.18.0.0/15; verify real public A records via DoH
        if (res.address.startsWith('198.18.') || res.address.startsWith('198.19.')) {
          const dohIps = await resolveDohARecords(parsed.hostname);
          if (!dohIps.length) return [];
        } else {
          return [];
        }
      }
    } catch {
      return [];
    }
  }

  try {
    const resp = await fetchWithTimeout(
      url,
      { headers: { 'User-Agent': 'cfcat/1.0' }, redirect: 'manual' },
      6000
    );
    if (!resp.ok) return [];
    const text = await readTextWithLimit(resp, 262_144);
    return parseCandidatesText(text, maxItems, label);
  } catch {
    return [];
  }
}

export async function harvestPublicPools(
  region = 'ALL',
  customFeedUrl = '',
  maxCandidates = 420
): Promise<{ harvested: CandidateItem[]; sources: string[] }> {
  const reg = REGION_LABELS[region.toUpperCase()] ? region.toUpperCase() : 'ALL';
  const dohTargets: Array<[string, string]> = [];
  const rawTargets: Array<[string, string]> = [];

  if (reg === 'ALL') {
    for (const k of ['HK', 'TW', 'JP', 'SG', 'KR', 'US', 'EU', 'GLOBAL']) {
      dohTargets.push(...(PUBLIC_DOH_POOLS[k] || []));
    }
    for (const k of ['HK', 'TW', 'US', 'GLOBAL']) {
      rawTargets.push(...(PUBLIC_RAW_FEEDS[k] || []));
    }
  } else {
    dohTargets.push(...(PUBLIC_DOH_POOLS[reg] || []));
    rawTargets.push(...(PUBLIC_RAW_FEEDS[reg] || []));
    rawTargets.push(...(PUBLIC_RAW_FEEDS.GLOBAL || []));
  }

  if (customFeedUrl.trim()) {
    rawTargets.push([customFeedUrl.trim(), 'Custom Feed']);
  }

  const [dohResults, rawResults] = await Promise.all([
    Promise.all(dohTargets.map(async ([dom, lbl]) => ({ lbl, ips: await resolveDohARecords(dom) }))),
    Promise.all(rawTargets.map(async ([u, lbl]) => ({ lbl, rows: await fetchRawFeed(u, lbl, 180) }))),
  ]);

  const harvested: CandidateItem[] = [];
  const sources: string[] = [];
  const seen = new Set<string>();
  const add = (it: CandidateItem) => {
    const key = `${it.host.toLowerCase()}:${it.port}`;
    if (!seen.has(key) && harvested.length < maxCandidates) {
      seen.add(key);
      harvested.push(it);
    }
  };

  const perPoolCap = reg === 'ALL' ? 40 : 110;
  for (const r of dohResults) {
    if (r.ips.length > 0) {
      sources.push(`${r.lbl} (${r.ips.length})`);
      for (const ip of r.ips.slice(0, perPoolCap)) {
        add({ raw: `${ip}:443`, host: ip, port: 443, remark: r.lbl, source: r.lbl });
      }
    }
  }
  for (const r of rawResults) {
    if (r.rows.length > 0) {
      sources.push(`${r.lbl} (${r.rows.length})`);
      for (const row of r.rows) add(row);
    }
  }

  return { harvested, sources };
}

async function batchLookupIpApi(ips: string[]): Promise<Record<string, IpMeta>> {
  const unique = Array.from(new Set(ips.filter((ip) => isPublicRoutableIp(ip))));
  if (!unique.length) return {};

  const chunks: string[][] = [];
  for (let i = 0; i < unique.length; i += 100) {
    chunks.push(unique.slice(i, i + 100));
  }

  const out: Record<string, IpMeta> = {};
  await Promise.all(
    chunks.map(async (chunk) => {
      try {
        const resp = await fetchWithTimeout(
          'http://ip-api.com/batch?fields=query,status,country,countryCode,city,isp,org,as,hosting,proxy,mobile,reverse',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'User-Agent': 'cfcat/1.0' },
            body: JSON.stringify(chunk),
          },
          7000
        );
        if (!resp.ok) return;
        const rows = (await resp.json()) as Array<Record<string, unknown>>;
        if (!Array.isArray(rows)) return;
        for (const row of rows) {
          if (row.status !== 'success' || typeof row.query !== 'string') continue;
          out[row.query] = {
            country: String(row.country || ''),
            countryCode: String(row.countryCode || '').toUpperCase(),
            city: String(row.city || ''),
            isp: String(row.isp || ''),
            org: String(row.org || ''),
            asn: String(row.as || ''),
            hosting: typeof row.hosting === 'boolean' ? row.hosting : null,
            proxy: typeof row.proxy === 'boolean' ? row.proxy : null,
            mobile: typeof row.mobile === 'boolean' ? row.mobile : null,
            reverse: String(row.reverse || ''),
          };
        }
      } catch {
        // ignore batch failure
      }
    })
  );
  return out;
}

async function reverseDns(ip: string): Promise<string> {
  if (isCloudflareEdgeRuntime()) return '';
  try {
    const dnsMod = (await import(/* @vite-ignore */ 'node:dns')) as typeof import('node:dns');
    const hosts = await Promise.race([
      dnsMod.promises.reverse(ip),
      new Promise<string[]>((resolve) => setTimeout(() => resolve([]), 1800)),
    ]);
    return hosts[0] || '';
  } catch {
    return '';
  }
}

async function lookupIpQuery(ip: string): Promise<IpMeta> {
  if (!isPublicRoutableIp(ip)) return { lookupError: 'Non-public IP' };
  try {
    const [resp, ptr] = await Promise.all([
      fetchWithTimeout(
        `https://api.ipquery.io/${encodeURIComponent(ip)}?format=json`,
        { headers: { 'User-Agent': 'cfcat/1.0' } },
        5000
      ),
      reverseDns(ip),
    ]);
    if (!resp.ok) return { reverse: ptr, lookupError: `HTTP ${resp.status}` };
    const data = (await resp.json()) as Record<string, Record<string, unknown>>;
    const isp = data.isp || {};
    const loc = data.location || {};
    const risk = data.risk || {};
    const flags = [risk.is_vpn, risk.is_proxy, risk.is_tor];
    const proxyFlag = flags.some((x) => x === true)
      ? true
      : flags.every((x) => x === false)
        ? false
        : null;
    return {
      country: String(loc.country || ''),
      countryCode: String(loc.country_code || '').toUpperCase(),
      city: String(loc.city || ''),
      isp: String(isp.isp || ''),
      org: String(isp.org || ''),
      asn: String(isp.asn || ''),
      hosting: typeof risk.is_datacenter === 'boolean' ? risk.is_datacenter : null,
      proxy: proxyFlag,
      mobile: typeof risk.is_mobile === 'boolean' ? risk.is_mobile : null,
      reverse: ptr,
    };
  } catch {
    return { lookupError: 'IPQuery timeout' };
  }
}

async function getLocalPublicIp(): Promise<string | null> {
  try {
    const resp = await fetchWithTimeout(
      'https://speed.cloudflare.com/cdn-cgi/trace',
      { headers: { 'User-Agent': 'cfcat/1.0' } },
      3500
    );
    if (!resp.ok) return null;
    const text = await readTextWithLimit(resp, 16_384);
    for (const line of text.split(/\r?\n/)) {
      if (line.startsWith('ip=')) {
        const ip = line.slice(3).trim();
        if (isPublicRoutableIp(ip)) return ip;
      }
    }
  } catch {
    // ignore
  }
  return null;
}

async function probeCfReverseProxy(
  ip: string,
  port: number,
  timeoutMs: number,
  callerIp: string | null
): Promise<{
  reachable: boolean;
  latencyMs: number | null;
  cfProxyOk: boolean;
  cfColo: string;
  traceIp: string;
  connError: string | null;
}> {
  const tlsMod = (await import(/* @vite-ignore */ 'node:tls')) as typeof import('node:tls');
  const dnsMod = (await import(/* @vite-ignore */ 'node:dns')) as typeof import('node:dns');
  const safeLookup = createSafeDnsLookup(dnsMod);

  const started = Date.now();
  return await new Promise((resolve) => {
    let settled = false;
    let rawResp = '';
    let socket: import('node:tls').TLSSocket | null = null;

    const finish = (res: {
      reachable: boolean;
      latencyMs: number | null;
      cfProxyOk: boolean;
      cfColo: string;
      traceIp: string;
      connError: string | null;
    }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket?.destroy();
      } catch {
        // ignore
      }
      resolve(res);
    };

    const timer = setTimeout(
      () =>
        finish({
          reachable: false,
          latencyMs: null,
          cfProxyOk: false,
          cfColo: '',
          traceIp: '',
          connError: 'Timeout',
        }),
      timeoutMs
    );

    try {
      socket = tlsMod.connect({
        host: ip,
        port,
        servername: 'speed.cloudflare.com',
        rejectUnauthorized: false,
        lookup: safeLookup as unknown as import('node:net').LookupFunction,
        timeout: timeoutMs,
      });
    } catch (err) {
      clearTimeout(timer);
      finish({
        reachable: false,
        latencyMs: null,
        cfProxyOk: false,
        cfColo: '',
        traceIp: '',
        connError: err instanceof Error ? err.message : 'TLS init failed',
      });
      return;
    }

    socket.on('secureConnect', () => {
      socket?.write(
        'GET /cdn-cgi/trace HTTP/1.1\r\n' +
          'Host: speed.cloudflare.com\r\n' +
          'User-Agent: cfcat-probe/1.0\r\n' +
          'Connection: close\r\n\r\n'
      );
    });

    socket.on('data', (chunk: Buffer) => {
      if (rawResp.length < 4096) {
        rawResp += chunk.subarray(0, 4096 - rawResp.length).toString('utf8');
      }
      if (rawResp.length >= 4096) socket?.end();
    });

    socket.on('end', () => {
      clearTimeout(timer);
      const totalMs = Math.max(1, Date.now() - started);
      const sep = rawResp.indexOf('\r\n\r\n');
      const body = sep >= 0 ? rawResp.slice(sep + 4) : rawResp;
      const kv: Record<string, string> = {};
      for (const line of body.split(/\r?\n/)) {
        const eq = line.indexOf('=');
        if (eq > 0) kv[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
      }
      const colo = kv.colo || '';
      const traceIp = kv.ip || '';
      const isCfTrace = Boolean(colo && kv.h === 'speed.cloudflare.com');

      if (isCfTrace && callerIp && traceIp === callerIp) {
        finish({
          reachable: true,
          latencyMs: totalMs,
          cfProxyOk: false,
          cfColo: colo,
          traceIp,
          connError: 'Direct CF edge (not reverse proxy)',
        });
        return;
      }

      finish({
        reachable: true,
        latencyMs: totalMs,
        cfProxyOk: isCfTrace,
        cfColo: colo,
        traceIp,
        connError: isCfTrace ? null : 'Not a valid CF reverse proxy',
      });
    });

    socket.on('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      finish({
        reachable: false,
        latencyMs: null,
        cfProxyOk: false,
        cfColo: '',
        traceIp: '',
        connError: err.code || err.message,
      });
    });

    socket.on('timeout', () => {
      clearTimeout(timer);
      finish({
        reachable: false,
        latencyMs: null,
        cfProxyOk: false,
        cfColo: '',
        traceIp: '',
        connError: 'Timeout',
      });
    });
  });
}

function mergeMeta(primary: IpMeta, secondary: IpMeta): IpMeta {
  if (!primary || Object.keys(primary).length === 0) return secondary;
  if (!secondary || secondary.lookupError) return primary;

  const orBool = (a?: boolean | null, b?: boolean | null): boolean | null => {
    if (a === true || b === true) return true;
    if (a === false && b === false) return false;
    if (typeof b === 'boolean') return b;
    if (typeof a === 'boolean') return a;
    return null;
  };

  return {
    country: secondary.country || primary.country || '',
    countryCode: secondary.countryCode || primary.countryCode || '',
    city: secondary.city || primary.city || '',
    isp: secondary.isp || primary.isp || '',
    org: secondary.org || primary.org || '',
    asn: secondary.asn || primary.asn || '',
    hosting: orBool(primary.hosting, secondary.hosting),
    proxy: orBool(primary.proxy, secondary.proxy),
    mobile: orBool(primary.mobile, secondary.mobile),
    reverse: secondary.reverse || primary.reverse || '',
  };
}

export function classifyCandidate(
  reachable: boolean,
  ip: string | null,
  meta: IpMeta,
  cfProxyOk: boolean | null
): { grade: ProxyIpGrade; label: string; rank: number } {
  if (!reachable || !ip) return { grade: 'UNREACHABLE', label: 'Unreachable', rank: 60 };
  if (!isPublicRoutableIp(ip)) return { grade: 'NON_PUBLIC', label: 'Non-public', rank: 55 };
  if (cfProxyOk === false) return { grade: 'NOT_CF_PROXY', label: 'Not CF Proxy', rank: 52 };
  if (meta.lookupError && !meta.isp) return { grade: 'UNKNOWN', label: 'Unknown ASN', rank: 45 };

  const ptr = (meta.reverse || '').toLowerCase().replace(/\.$/, '');
  const ispOrg = `${meta.isp || ''} ${meta.org || ''}`.toLowerCase();
  const isDc =
    meta.hosting === true ||
    DATACENTER_PTR_PATTERNS.some((p) => p.test(ptr)) ||
    DATACENTER_ORG_KEYWORDS.some((kw) => ispOrg.includes(kw));
  const isResPtr = RESIDENTIAL_PTR_PATTERNS.some((p) => p.test(ptr));
  const prefix = cfProxyOk === true ? 'Verified · ' : '';

  if (isDc) return { grade: 'DATACENTER', label: `${prefix}Datacenter`, rank: 50 };
  if (meta.proxy === true) return { grade: 'PROXY_FLAGGED', label: `${prefix}Proxy Flagged`, rank: 40 };
  if (meta.mobile === true) return { grade: 'MOBILE', label: `${prefix}Mobile ISP`, rank: 30 };
  if (meta.hosting === false && meta.proxy === false && meta.mobile === false && isResPtr) {
    return { grade: 'RESIDENTIAL_STRONG', label: `${prefix}Strong Residential`, rank: 10 };
  }
  if (meta.hosting === false && meta.proxy === false && meta.mobile === false && ispOrg.trim()) {
    return { grade: 'RESIDENTIAL_CANDIDATE', label: `${prefix}Residential`, rank: 20 };
  }
  return { grade: 'UNKNOWN', label: `${prefix}Review`, rank: 35 };
}

function matchesRegion(countryCode: string, region: string): boolean {
  const reg = region.toUpperCase();
  if (reg === 'ALL') return true;
  const cc = countryCode.toUpperCase();
  if (reg === 'EU') return EU_COUNTRIES.has(cc);
  return cc === reg;
}

async function deepVerifyOne(
  item: CandidateItem,
  coarse: IpMeta | undefined,
  timeoutMs: number,
  callerIp: string | null
): Promise<ProxyIpResult> {
  let resolvedIp: string | null = null;
  if (isPublicRoutableIp(item.host)) {
    resolvedIp = item.host;
  } else {
    try {
      const dnsMod = (await import(/* @vite-ignore */ 'node:dns')) as typeof import('node:dns');
      const res = await dnsMod.promises.lookup(item.host);
      if (isPublicRoutableIp(res.address)) resolvedIp = res.address;
    } catch {
      resolvedIp = null;
    }
  }

  if (!resolvedIp) {
    return {
      raw: item.raw,
      host: item.host,
      port: item.port,
      remark: item.remark,
      source: item.source,
      ip: null,
      traceIp: '',
      cfProxyOk: false,
      cfColo: '',
      reachable: false,
      latencyMs: null,
      connError: 'DNS resolution failed',
      grade: 'UNREACHABLE',
      gradeLabel: 'Unreachable',
      sortRank: 60,
      countryCode: '',
      city: '',
      isp: '',
      asn: '',
      reverseDns: '',
      hosting: null,
      proxy: null,
      mobile: null,
      lookupError: null,
    };
  }

  const probe = await probeCfReverseProxy(resolvedIp, item.port, timeoutMs, callerIp);
  const effectiveIp = probe.traceIp && isPublicRoutableIp(probe.traceIp) ? probe.traceIp : resolvedIp;

  let meta: IpMeta = { ...(coarse || {}) };
  if (probe.reachable && probe.cfProxyOk) {
    const ipq = await lookupIpQuery(effectiveIp);
    meta = mergeMeta(effectiveIp === resolvedIp ? meta : {}, ipq);
  }

  const cls = classifyCandidate(probe.reachable, effectiveIp, meta, probe.cfProxyOk);
  return {
    raw: item.raw,
    host: item.host,
    port: item.port,
    remark: item.remark,
    source: item.source,
    ip: resolvedIp,
    traceIp: probe.traceIp,
    cfProxyOk: probe.cfProxyOk,
    cfColo: probe.cfColo,
    reachable: probe.reachable,
    latencyMs: probe.latencyMs,
    connError: probe.connError,
    grade: cls.grade,
    gradeLabel: cls.label,
    sortRank: cls.rank,
    countryCode: meta.countryCode || '',
    city: meta.city || '',
    isp: meta.isp || meta.org || '',
    asn: meta.asn || '',
    reverseDns: meta.reverse || '',
    hosting: meta.hosting ?? null,
    proxy: meta.proxy ?? null,
    mobile: meta.mobile ?? null,
    lookupError: meta.lookupError || null,
  };
}

async function runPool<T, R>(items: T[], concurrency: number, fn: (it: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  async function worker() {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await fn(items[idx]);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, () => worker()));
  return results;
}

export async function screenProxyIpCandidates(rawText: string, timeoutMs = 3500) {
  if (isCloudflareEdgeRuntime()) {
    throw new Error('Live TLS ProxyIP screening requires local Node.js runtime');
  }
  const items = parseCandidatesText(rawText, 60, 'Manual');
  if (!items.length) {
    throw new Error('Provide at least one public ProxyIP candidate (ip:port per line)');
  }
  const literalIps = items.map((i) => i.host).filter((h) => isPublicRoutableIp(h));
  const [callerIp, coarseMap] = await Promise.all([
    getLocalPublicIp(),
    literalIps.length >= 2 ? batchLookupIpApi(literalIps) : Promise.resolve({} as Record<string, IpMeta>),
  ]);

  const results = await runPool(items, 10, (it) =>
    deepVerifyOne(it, coarseMap[it.host], timeoutMs, callerIp)
  );
  results.sort((a, b) => a.sortRank - b.sortRank || (a.latencyMs ?? 999999) - (b.latencyMs ?? 999999));

  return {
    mode: 'manual',
    total: results.length,
    harvestedTotal: results.length,
    reachable: results.filter((r) => r.reachable).length,
    cfVerifiedCount: results.filter((r) => r.cfProxyOk === true).length,
    residentialCount: results.filter(
      (r) => r.cfProxyOk === true && (r.grade === 'RESIDENTIAL_STRONG' || r.grade === 'RESIDENTIAL_CANDIDATE')
    ).length,
    results,
  };
}

export async function autoHuntProxyIps(params: {
  region?: string;
  customFeedUrl?: string;
  timeoutMs?: number;
  maxDeepProbe?: number;
}) {
  if (isCloudflareEdgeRuntime()) {
    throw new Error('Live residential ProxyIP hunting requires local Node.js runtime');
  }
  const reg = REGION_LABELS[(params.region || 'ALL').toUpperCase()]
    ? (params.region || 'ALL').toUpperCase()
    : 'ALL';
  const timeoutMs = params.timeoutMs ?? 3500;
  const maxDeepProbe = params.maxDeepProbe ?? 36;
  const t0 = Date.now();

  const { harvested, sources } = await harvestPublicPools(reg, params.customFeedUrl || '');
  if (!harvested.length) {
    throw new Error('No candidates harvested from public ProxyIP pools; check network connectivity');
  }

  const [callerIp, coarseMap] = await Promise.all([
    getLocalPublicIp(),
    batchLookupIpApi(harvested.map((h) => h.host)),
  ]);

  const resCandidates: CandidateItem[] = [];
  const otherNonDc: CandidateItem[] = [];
  const dcFallbacks: CandidateItem[] = [];

  for (const it of harvested) {
    const meta = coarseMap[it.host];
    if (!meta) {
      if (otherNonDc.length < 8) otherNonDc.push(it);
      continue;
    }
    if (!matchesRegion(meta.countryCode || '', reg)) continue;
    const cls = classifyCandidate(true, it.host, meta, null);
    if (cls.grade === 'RESIDENTIAL_STRONG' || cls.grade === 'RESIDENTIAL_CANDIDATE') {
      resCandidates.push(it);
    } else if (cls.grade === 'MOBILE' || cls.grade === 'UNKNOWN') {
      otherNonDc.push(it);
    } else if (cls.grade === 'DATACENTER' && !(meta.isp || '').toLowerCase().includes('cloudflare')) {
      dcFallbacks.push(it);
    }
  }

  const queue: CandidateItem[] = [];
  queue.push(...resCandidates.slice(0, maxDeepProbe));
  if (queue.length < maxDeepProbe) {
    queue.push(...otherNonDc.slice(0, Math.min(8, maxDeepProbe - queue.length)));
  }
  if (queue.length < maxDeepProbe) {
    queue.push(...dcFallbacks.slice(0, Math.max(6, Math.min(10, maxDeepProbe - queue.length))));
  }
  if (!queue.length) queue.push(...harvested.slice(0, 16));

  const results = await runPool(queue, 12, (it) =>
    deepVerifyOne(it, coarseMap[it.host], timeoutMs, callerIp)
  );
  results.sort((a, b) => a.sortRank - b.sortRank || (a.latencyMs ?? 999999) - (b.latencyMs ?? 999999));

  const cfVerifiedCount = results.filter((r) => r.cfProxyOk === true).length;
  const directEdgeHits = results.filter(
    (r) => r.connError === 'Direct CF edge (not reverse proxy)'
  ).length;
  const localProxySniffWarning =
    cfVerifiedCount === 0 && directEdgeHits >= 3
      ? 'Local proxy/TUN SNI sniffing detected (probes returned your own egress IP). Disable system proxy/TUN or add direct bypass rules for accurate verification.'
      : '';

  return {
    mode: 'auto',
    region: reg,
    regionLabel: REGION_LABELS[reg],
    elapsedSec: Number(((Date.now() - t0) / 1000).toFixed(1)),
    sources,
    harvestedTotal: harvested.length,
    coarseResidential: resCandidates.length,
    total: results.length,
    reachable: results.filter((r) => r.reachable).length,
    cfVerifiedCount,
    residentialCount: results.filter(
      (r) => r.cfProxyOk === true && (r.grade === 'RESIDENTIAL_STRONG' || r.grade === 'RESIDENTIAL_CANDIDATE')
    ).length,
    localProxySniffWarning,
    results,
  };
}
