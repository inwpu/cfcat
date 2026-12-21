import type { Socket, SocketAddress, SocketOptions } from 'cloudflare:sockets';
import { DEFAULT_ECH_CONFIG, DEFAULT_ENDPOINTS, parseEndpointsText } from '../shared/endpoints.ts';
import {
  buildBase64Sub,
  buildClashYaml,
  buildSingboxJson,
  normalizeAdminPath,
  normalizeEchConfig,
  normalizeWsPath,
} from '../shared/subscription.ts';
import type { EchConfig, EdgeMetaConfig, EndpointEntry } from '../shared/types.ts';
import { renderAdminHtml, renderDecoyHtml } from './adminHtml.ts';

// Optional build/deploy placeholders (empty by default; KV and env secrets take precedence)
const DEFAULT_UUID = '__CFCAT_UUID__';
const DEFAULT_PROXYIP = '__CFCAT_PROXYIP__';
const DEFAULT_OUTBOUND_PROXY = '__CFCAT_OUTBOUND_PROXY__';
const DEFAULT_WS_PATH = '__CFCAT_WS_PATH__';
const DEFAULT_ADMIN_PASSWORD = '__CFCAT_ADMIN_PASSWORD__';
const DEFAULT_ADMIN_PATH = '__CFCAT_ADMIN_PATH__';
const DEFAULT_SUB_TOKEN = '__CFCAT_SUB_TOKEN__';
const DEFAULT_NODE_PREFIX = '__CFCAT_NODE_PREFIX__';
const DEFAULT_DISGUISE_URL = '__CFCAT_DISGUISE_URL__';

const WS_READY_STATE_OPEN = 1;
const WS_READY_STATE_CLOSING = 2;
const KV_CACHE_TTL_MS = 15_000;
const SESSION_TTL_SEC = 7200;

const ADMIN_LOGIN_MAX_FAILURES = 5;
const ADMIN_LOGIN_WINDOW_MS = 10 * 60 * 1000;
const ADMIN_MAX_BODY_BYTES = 65_536;

const WS_RATE_LIMIT_MAX = 60;
const WS_RATE_LIMIT_WINDOW_MS = 60_000;
const UUID_STRIKE_MAX = 5;
const UUID_STRIKE_WINDOW_MS = 15 * 60 * 1000;
const UUID_STRIKE_BLOCK_MS = 15 * 60 * 1000;
const MAX_TRACKED_IPS = 2048;

const PROXY_HANDSHAKE_TIMEOUT_MS = 8_000;
const PROXY_MAX_CARRY_BYTES = 65_536;
const CAMOUFLAGE_TIMEOUT_MS = 5_000;
const DOH_TIMEOUT_MS = 5_000;

export const DEFAULT_BLOCKED_PORTS: readonly number[] = [
  25, 465, 587, 135, 137, 138, 139, 445, 3389,
];

interface Env {
  KV?: KVNamespace;
  UUID?: string;
  PROXYIP?: string;
  OUTBOUND_PROXY?: string;
  WS_PATH?: string;
  STRICT_WS_PATH?: string;
  ADMIN_PASSWORD?: string;
  ADMIN_PATH?: string;
  SUB_TOKEN?: string;
  SUB_ENABLED?: string;
  TUNNEL_ENABLED?: string;
  ALLOWED_COUNTRIES?: string;
  ALLOWED_IPS?: string;
  BLOCKED_PORTS?: string;
  NODE_PREFIX?: string;
  CUSTOM_DOMAIN?: string;
  DISGUISE_URL?: string;
  ECH_ENABLED?: string;
  ECH_DNS?: string;
  ECH_SNI?: string;
}

interface RuntimeConfig {
  uuid: string;
  subToken: string;
  hasDedicatedSubToken: boolean;
  subEnabled: boolean;
  tunnelEnabled: boolean;
  proxyIP: string;
  outboundProxy: string;
  wsPath: string;
  strictWsPath: boolean;
  adminPassword: string;
  adminPath: string;
  allowedCountries: string[];
  allowedIps: string[];
  blockedPorts: number[];
  nodePrefix: string;
  disguiseUrl: string;
  host: string;
  ech: EchConfig;
  endpoints: EndpointEntry[];
  kvBound: boolean;
}

type ConnectFn = (address: string | SocketAddress, options?: SocketOptions) => Socket;
let cachedConnect: ConnectFn | null = null;

async function getCloudflareConnect(): Promise<ConnectFn> {
  if (!cachedConnect) {
    const mod = await import('cloudflare:sockets');
    cachedConnect = mod.connect;
  }
  return cachedConnect;
}

// ---------------- In-Isolate State & Rate Limiters ----------------

let cachedMeta: { raw: Partial<EdgeMetaConfig>; expiresAt: number } | null = null;

interface RateEntry {
  count: number;
  resetAt: number;
}

interface StrikeEntry {
  strikes: number;
  windowResetAt: number;
  blockedUntil: number;
}

const adminLoginFailures = new Map<string, RateEntry>();
const wsHandshakeRates = new Map<string, RateEntry>();
const uuidStrikeMap = new Map<string, StrikeEntry>();

export function resetInIsolateState(): void {
  cachedMeta = null;
  adminLoginFailures.clear();
  wsHandshakeRates.clear();
  uuidStrikeMap.clear();
}

function pruneMap<T>(map: Map<string, T>, isExpired: (v: T) => boolean): void {
  if (map.size < MAX_TRACKED_IPS) return;
  for (const [k, v] of map.entries()) {
    if (isExpired(v)) map.delete(k);
  }
  while (map.size >= MAX_TRACKED_IPS) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

function getClientIp(request: Request): string {
  const cfIp = (request.headers.get('CF-Connecting-IP') || '').trim();
  if (cfIp) return cfIp;
  return 'unknown';
}

function checkAdminLockout(clientIp: string, now: number): { locked: boolean; retryAfterSec: number } {
  const entry = adminLoginFailures.get(clientIp);
  if (!entry) return { locked: false, retryAfterSec: 0 };
  if (now >= entry.resetAt) {
    adminLoginFailures.delete(clientIp);
    return { locked: false, retryAfterSec: 0 };
  }
  if (entry.count >= ADMIN_LOGIN_MAX_FAILURES) {
    return { locked: true, retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) };
  }
  return { locked: false, retryAfterSec: 0 };
}

function recordAdminLoginFailure(clientIp: string, now: number): void {
  pruneMap(adminLoginFailures, (v) => now >= v.resetAt);
  const existing = adminLoginFailures.get(clientIp);
  if (!existing || now >= existing.resetAt) {
    adminLoginFailures.set(clientIp, { count: 1, resetAt: now + ADMIN_LOGIN_WINDOW_MS });
  } else {
    existing.count += 1;
  }
}

function clearAdminLoginFailures(clientIp: string): void {
  adminLoginFailures.delete(clientIp);
}

function checkWsRateLimit(clientIp: string, now: number): { limited: boolean; retryAfterSec: number } {
  pruneMap(wsHandshakeRates, (v) => now >= v.resetAt);
  const existing = wsHandshakeRates.get(clientIp);
  if (!existing || now >= existing.resetAt) {
    wsHandshakeRates.set(clientIp, { count: 1, resetAt: now + WS_RATE_LIMIT_WINDOW_MS });
    return { limited: false, retryAfterSec: 0 };
  }
  if (existing.count >= WS_RATE_LIMIT_MAX) {
    return { limited: true, retryAfterSec: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)) };
  }
  existing.count += 1;
  return { limited: false, retryAfterSec: 0 };
}

function isIpStrikeBlocked(clientIp: string, now: number): boolean {
  const entry = uuidStrikeMap.get(clientIp);
  if (!entry) return false;
  if (entry.blockedUntil > now) return true;
  if (now >= entry.windowResetAt && entry.blockedUntil <= now) {
    uuidStrikeMap.delete(clientIp);
  }
  return false;
}

function recordUuidStrike(clientIp: string): void {
  const now = Date.now();
  pruneMap(uuidStrikeMap, (v) => now >= v.windowResetAt && now >= v.blockedUntil);
  const existing = uuidStrikeMap.get(clientIp);
  if (!existing || (now >= existing.windowResetAt && now >= existing.blockedUntil)) {
    uuidStrikeMap.set(clientIp, {
      strikes: 1,
      windowResetAt: now + UUID_STRIKE_WINDOW_MS,
      blockedUntil: 0,
    });
    return;
  }
  existing.strikes += 1;
  if (existing.strikes >= UUID_STRIKE_MAX) {
    existing.blockedUntil = now + UUID_STRIKE_BLOCK_MS;
    existing.windowResetAt = existing.blockedUntil;
  }
}

function clearUuidStrikes(clientIp: string): void {
  uuidStrikeMap.delete(clientIp);
}

// ---------------- Config Loading & Policy Normalization ----------------

function cleanPlaceholder(val: string | undefined, fallback = ''): string {
  const s = (val || '').trim();
  if (!s || (s.startsWith('__CFCAT_') && s.endsWith('__'))) return fallback;
  return s;
}

function parseBoolEnv(val: string | undefined): boolean | undefined {
  if (val === undefined) return undefined;
  const s = val.trim().toLowerCase();
  if (!s) return undefined;
  if (s === '1' || s === 'true' || s === 'yes') return true;
  if (s === '0' || s === 'false' || s === 'no') return false;
  return undefined;
}

function normalizeCountryList(raw: unknown): string[] {
  const items = Array.isArray(raw)
    ? raw.map((x) => String(x || ''))
    : typeof raw === 'string'
      ? raw.split(/[\s,;\n]+/)
      : [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    const code = item.trim().toUpperCase();
    if (!code) continue;
    if (/^[A-Z]{2}$/.test(code) && !seen.has(code)) {
      seen.add(code);
      out.push(code);
    }
  }
  return out;
}

function normalizeIpAllowList(raw: unknown): string[] {
  const items = Array.isArray(raw)
    ? raw.map((x) => String(x || ''))
    : typeof raw === 'string'
      ? raw.split(/[\s,;\n]+/)
      : [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    const entry = item.trim();
    if (!entry || entry.length > 64 || /[\s\x00-\x1f\x7f]/.test(entry)) continue;
    const key = entry.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(entry);
    }
    if (out.length >= 64) break;
  }
  return out;
}

function normalizeBlockedPorts(raw: unknown): number[] {
  if (raw === undefined || raw === null) {
    return [...DEFAULT_BLOCKED_PORTS];
  }
  const items = Array.isArray(raw)
    ? raw
    : typeof raw === 'string'
      ? raw
          .split(/[\s,;\n]+/)
          .map((s) => s.trim())
          .filter(Boolean)
      : null;
  if (!items) return [...DEFAULT_BLOCKED_PORTS];
  const out: number[] = [];
  const seen = new Set<number>();
  for (const item of items) {
    const n = Number(item);
    if (Number.isInteger(n) && n >= 1 && n <= 65535 && !seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  return out;
}

async function readKvMetaCached(env: Env): Promise<Partial<EdgeMetaConfig>> {
  if (!env?.KV) return {};
  const now = Date.now();
  if (cachedMeta && cachedMeta.expiresAt > now) {
    return cachedMeta.raw;
  }
  try {
    const rawText = await env.KV.get('meta');
    const parsed = rawText ? (JSON.parse(rawText) as Partial<EdgeMetaConfig>) : {};
    cachedMeta = { raw: parsed && typeof parsed === 'object' ? parsed : {}, expiresAt: now + KV_CACHE_TTL_MS };
    return cachedMeta.raw;
  } catch {
    return {};
  }
}

function invalidateKvCache(): void {
  cachedMeta = null;
}

async function loadConfig(env: Env, hostname: string): Promise<RuntimeConfig> {
  const kvMeta = await readKvMetaCached(env);

  const uuid = (kvMeta.uuid || env?.UUID || cleanPlaceholder(DEFAULT_UUID)).trim();

  const rawSubToken = (
    kvMeta.sub_token !== undefined
      ? String(kvMeta.sub_token || '')
      : env?.SUB_TOKEN || cleanPlaceholder(DEFAULT_SUB_TOKEN)
  ).trim();
  const hasDedicatedSubToken = rawSubToken.length > 0;
  const subToken = hasDedicatedSubToken ? rawSubToken : uuid;

  const subEnabledEnv = parseBoolEnv(env?.SUB_ENABLED);
  const subEnabled =
    typeof kvMeta.sub_enabled === 'boolean'
      ? kvMeta.sub_enabled
      : subEnabledEnv !== undefined
        ? subEnabledEnv
        : true;

  const tunnelEnabledEnv = parseBoolEnv(env?.TUNNEL_ENABLED);
  const tunnelEnabled =
    typeof kvMeta.tunnel_enabled === 'boolean'
      ? kvMeta.tunnel_enabled
      : tunnelEnabledEnv !== undefined
        ? tunnelEnabledEnv
        : true;

  const proxyIP = (
    kvMeta.proxy_ip !== undefined
      ? kvMeta.proxy_ip
      : env?.PROXYIP || cleanPlaceholder(DEFAULT_PROXYIP)
  ).trim();
  const outboundProxy = (
    kvMeta.outbound_proxy !== undefined
      ? kvMeta.outbound_proxy
      : env?.OUTBOUND_PROXY || cleanPlaceholder(DEFAULT_OUTBOUND_PROXY)
  ).trim();

  let wsPath = '/';
  try {
    wsPath = normalizeWsPath(kvMeta.ws_path || env?.WS_PATH || cleanPlaceholder(DEFAULT_WS_PATH, '/'));
  } catch {
    wsPath = '/';
  }

  const wsBasePath = wsPath.split('?')[0] || '/';
  const strictEnv = parseBoolEnv(env?.STRICT_WS_PATH);
  const strictWsPath =
    typeof kvMeta.strict_ws_path === 'boolean'
      ? kvMeta.strict_ws_path
      : strictEnv !== undefined
        ? strictEnv
        : wsBasePath !== '/';

  const adminPassword = (
    kvMeta.admin_password ||
    env?.ADMIN_PASSWORD ||
    cleanPlaceholder(DEFAULT_ADMIN_PASSWORD)
  ).trim();

  let adminPath = '/admin';
  try {
    adminPath = normalizeAdminPath(
      kvMeta.admin_path !== undefined
        ? kvMeta.admin_path
        : env?.ADMIN_PATH || cleanPlaceholder(DEFAULT_ADMIN_PATH, '/admin')
    );
  } catch {
    adminPath = '/admin';
  }

  const allowedCountries = normalizeCountryList(
    kvMeta.owner_policy?.allowed_countries ?? kvMeta.allowed_countries ?? env?.ALLOWED_COUNTRIES
  );
  const allowedIps = normalizeIpAllowList(
    kvMeta.owner_policy?.allowed_ips ?? kvMeta.allowed_ips ?? env?.ALLOWED_IPS
  );
  const blockedPorts = normalizeBlockedPorts(
    kvMeta.blocked_ports ?? kvMeta.owner_policy?.blocked_ports ?? env?.BLOCKED_PORTS
  );

  const nodePrefix = (
    kvMeta.node_prefix ||
    env?.NODE_PREFIX ||
    cleanPlaceholder(DEFAULT_NODE_PREFIX, 'CFcat')
  ).trim();

  const disguiseUrl = (
    kvMeta.disguise_url !== undefined
      ? kvMeta.disguise_url
      : env?.DISGUISE_URL || cleanPlaceholder(DEFAULT_DISGUISE_URL)
  ).trim();

  const customHost = (kvMeta.custom_domain || env?.CUSTOM_DOMAIN || '').trim();
  const ech = normalizeEchConfig({
    enabled:
      kvMeta.ech?.enabled ??
      (env?.ECH_ENABLED !== undefined
        ? env.ECH_ENABLED !== '0' && env.ECH_ENABLED !== 'false'
        : DEFAULT_ECH_CONFIG.enabled),
    dns: kvMeta.ech?.dns || env?.ECH_DNS || DEFAULT_ECH_CONFIG.dns,
    sni: kvMeta.ech?.sni || env?.ECH_SNI || DEFAULT_ECH_CONFIG.sni,
  });

  const endpoints =
    Array.isArray(kvMeta.endpoints) && kvMeta.endpoints.length > 0
      ? kvMeta.endpoints
      : DEFAULT_ENDPOINTS;

  return {
    uuid,
    subToken,
    hasDedicatedSubToken,
    subEnabled,
    tunnelEnabled,
    proxyIP,
    outboundProxy,
    wsPath,
    strictWsPath,
    adminPassword,
    adminPath,
    allowedCountries,
    allowedIps,
    blockedPorts,
    nodePrefix,
    disguiseUrl,
    host: customHost || hostname,
    ech,
    endpoints,
    kvBound: Boolean(env?.KV),
  };
}

// ---------------- Constant-time HMAC Auth ----------------

export function timingSafeEqualStr(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  const len = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < len; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

async function hmacHex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function issueSessionToken(secret: string): Promise<string> {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC;
  const sig = await hmacHex(secret, `cfcat-admin:${exp}`);
  return `${exp}.${sig}`;
}

async function verifyAdminBearer(request: Request, cfg: RuntimeConfig): Promise<boolean> {
  if (!cfg.adminPassword) return false;
  const auth = request.headers.get('Authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token) return false;

  const dot = token.indexOf('.');
  if (dot > 0) {
    const expStr = token.slice(0, dot);
    const sig = token.slice(dot + 1);
    const exp = Number(expStr);
    if (Number.isInteger(exp) && exp > Math.floor(Date.now() / 1000)) {
      const expected = await hmacHex(cfg.adminPassword, `cfcat-admin:${exp}`);
      if (timingSafeEqualStr(sig, expected)) return true;
    }
  }
  return false;
}

function verifySubToken(provided: string, cfg: RuntimeConfig): boolean {
  const token = (provided || '').trim();
  if (!token || !cfg.subToken) return false;
  if (cfg.hasDedicatedSubToken) {
    return timingSafeEqualStr(token, cfg.subToken);
  }
  return timingSafeEqualStr(token.toLowerCase(), cfg.uuid.toLowerCase());
}

async function verifyHealthAuth(request: Request, url: URL, cfg: RuntimeConfig): Promise<boolean> {
  if (await verifyAdminBearer(request, cfg)) return true;
  const token = (url.searchParams.get('token') || '').trim();
  if (!token) return false;
  if (verifySubToken(token, cfg)) return true;
  if (cfg.uuid && timingSafeEqualStr(token.toLowerCase(), cfg.uuid.toLowerCase())) return true;
  return false;
}

// ---------------- IP Parsing, Owner Policy & Destination Firewall ----------------

function parseIpv4Bytes(ip: string): Uint8Array | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const part = parts[i];
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

function isBlockedIpv4Bytes(b: Uint8Array): boolean {
  const [a, c2, c3] = [b[0], b[1], b[2]];
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && c2 >= 64 && c2 <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && c2 === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
  if (a === 172 && c2 >= 16 && c2 <= 31) return true; // 172.16.0.0/12
  if (a === 192 && c2 === 0 && c3 === 0) return true; // 192.0.0.0/24
  if (a === 192 && c2 === 0 && c3 === 2) return true; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && c2 === 168) return true; // 192.168.0.0/16
  if (a === 198 && (c2 === 18 || c2 === 19)) return true; // 198.18.0.0/15
  if (a === 198 && c2 === 51 && c3 === 100) return true; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && c2 === 0 && c3 === 113) return true; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true; // 224.0.0.0/4 multicast & 240.0.0.0/4 reserved/broadcast
  return false;
}

export function ipv6ToBytes(ip: string): Uint8Array | null {
  let clean = String(ip || '').trim().replace(/^\[|\]$/g, '').toLowerCase();
  const zoneIdx = clean.indexOf('%');
  if (zoneIdx >= 0) clean = clean.slice(0, zoneIdx);
  if (!clean || !clean.includes(':')) return null;

  const lastColon = clean.lastIndexOf(':');
  const tail = clean.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIpv4Bytes(tail);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    clean = `${clean.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = clean.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (left.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;
  if (right.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return null;

  const missing = 8 - (left.length + right.length);
  if (halves.length === 1) {
    if (missing !== 0) return null;
  } else if (missing < 1) {
    return null;
  }

  const groups = [...left, ...new Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const val = parseInt(groups[i], 16);
    out[i * 2] = (val >> 8) & 0xff;
    out[i * 2 + 1] = val & 0xff;
  }
  return out;
}

function isBlockedIpv6Bytes(b: Uint8Array): boolean {
  let allZeroFirst10 = true;
  for (let i = 0; i < 10; i++) {
    if (b[i] !== 0) {
      allZeroFirst10 = false;
      break;
    }
  }
  const allZeroFirst12 = allZeroFirst10 && b[10] === 0 && b[11] === 0;
  // ::/96 covers ::, ::1, and deprecated IPv4-compatible addresses
  if (allZeroFirst12) return true;
  // ::ffff:0:0/96 IPv4-mapped IPv6
  if (allZeroFirst10 && b[10] === 0xff && b[11] === 0xff) {
    return isBlockedIpv4Bytes(b.subarray(12, 16));
  }
  // ::ffff:0:0:0/96 IPv4-translated
  if (
    b[0] === 0 && b[1] === 0 && b[2] === 0 && b[3] === 0 &&
    b[4] === 0 && b[5] === 0 && b[6] === 0 && b[7] === 0 &&
    b[8] === 0xff && b[9] === 0xff && b[10] === 0 && b[11] === 0
  ) {
    return isBlockedIpv4Bytes(b.subarray(12, 16));
  }
  // fc00::/7 Unique Local Address
  if ((b[0] & 0xfe) === 0xfc) return true;
  // fe80::/10 Link-Local & fec0::/10 Site-Local
  if (b[0] === 0xfe && (b[1] & 0x80) === 0x80) return true;
  // ff00::/8 Multicast
  if (b[0] === 0xff) return true;
  // 100::/64 Discard-Only
  if (b[0] === 0x01 && b[1] === 0x00 && b[2] === 0 && b[3] === 0 && b[4] === 0 && b[5] === 0 && b[6] === 0 && b[7] === 0) {
    return true;
  }
  // 2001:db8::/32 Documentation
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true;
  // 64:ff9b::/96 NAT64 well-known prefix -> check embedded IPv4
  if (
    b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b &&
    b[4] === 0 && b[5] === 0 && b[6] === 0 && b[7] === 0 &&
    b[8] === 0 && b[9] === 0 && b[10] === 0 && b[11] === 0
  ) {
    return isBlockedIpv4Bytes(b.subarray(12, 16));
  }
  // 64:ff9b:1::/48 local-use NAT64
  if (b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b && b[4] === 0x00 && b[5] === 0x01) {
    return true;
  }
  // 2002::/16 6to4 -> check embedded IPv4
  if (b[0] === 0x20 && b[1] === 0x02) {
    return isBlockedIpv4Bytes(b.subarray(2, 6));
  }
  return false;
}

export interface DestinationFirewallOptions {
  selfHosts?: string[];
  blockedPorts?: readonly number[];
}

export interface DestinationCheckResult {
  blocked: boolean;
  reason?: string;
}

export function checkDestinationFirewall(
  host: string,
  port: number,
  options: DestinationFirewallOptions = {}
): DestinationCheckResult {
  const clean = String(host || '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');
  if (!clean || /[\s\x00-\x1f\x7f]/.test(clean)) {
    return { blocked: true, reason: 'Empty or malformed destination host' };
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { blocked: true, reason: `Invalid destination port ${port}` };
  }

  const blockedPorts = options.blockedPorts ?? DEFAULT_BLOCKED_PORTS;
  if (blockedPorts.includes(port)) {
    return { blocked: true, reason: `Blocked port ${port}` };
  }

  if (options.selfHosts) {
    for (const sh of options.selfHosts) {
      const cleanSelf = String(sh || '')
        .trim()
        .toLowerCase()
        .replace(/^\[|\]$/g, '')
        .replace(/\.+$/, '');
      if (cleanSelf && clean === cleanSelf) {
        return { blocked: true, reason: 'Self-loop destination blocked' };
      }
    }
  }

  if (
    clean === 'localhost' ||
    clean === 'metadata' ||
    clean === 'instance-data' ||
    clean.endsWith('.localhost') ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    clean.endsWith('.localdomain') ||
    clean.endsWith('.home.arpa')
  ) {
    return { blocked: true, reason: 'Local or internal hostname blocked' };
  }

  const v4 = parseIpv4Bytes(clean);
  if (v4) {
    if (isBlockedIpv4Bytes(v4)) {
      return { blocked: true, reason: 'Private or reserved IPv4 destination blocked' };
    }
    return { blocked: false };
  }

  // Block obfuscated integer/octal/hex/shortened IPv4 literals (e.g. 2130706433, 0177.0.0.1, 127.1)
  if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/i.test(clean)) {
    return { blocked: true, reason: 'Non-canonical numeric IP literal blocked' };
  }

  if (clean.includes(':')) {
    const v6 = ipv6ToBytes(clean);
    if (!v6) {
      return { blocked: true, reason: 'Malformed IPv6 literal blocked' };
    }
    if (isBlockedIpv6Bytes(v6)) {
      return { blocked: true, reason: 'Private or reserved IPv6 destination blocked' };
    }
    return { blocked: false };
  }

  return { blocked: false };
}

export function isBlockedDestination(
  host: string,
  port: number,
  options: DestinationFirewallOptions = {}
): boolean {
  return checkDestinationFirewall(host, port, options).blocked;
}

function matchCidrBytes(ipBytes: Uint8Array, netBytes: Uint8Array, prefixLen: number): boolean {
  if (ipBytes.length !== netBytes.length) return false;
  const maxBits = ipBytes.length * 8;
  if (!Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > maxBits) return false;
  const fullBytes = Math.floor(prefixLen / 8);
  const remBits = prefixLen % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (ipBytes[i] !== netBytes[i]) return false;
  }
  if (remBits > 0) {
    const mask = (0xff << (8 - remBits)) & 0xff;
    if ((ipBytes[fullBytes] & mask) !== (netBytes[fullBytes] & mask)) return false;
  }
  return true;
}

export function matchesAllowedIp(clientIp: string, allowedList: string[]): boolean {
  if (!allowedList || allowedList.length === 0) return true;
  const cleanIp = String(clientIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!cleanIp || cleanIp === 'unknown') return false;

  const clientV4 = parseIpv4Bytes(cleanIp);
  const clientV6 = clientV4 ? null : ipv6ToBytes(cleanIp);
  const unwrappedV4 =
    clientV6 &&
    clientV6.subarray(0, 10).every((x) => x === 0) &&
    clientV6[10] === 0xff &&
    clientV6[11] === 0xff
      ? clientV6.subarray(12, 16)
      : null;

  for (const rawEntry of allowedList) {
    const entry = String(rawEntry || '').trim().toLowerCase();
    if (!entry) continue;

    if (entry.includes('/')) {
      const parts = entry.split('/');
      if (parts.length !== 2) continue;
      const prefixLen = Number(parts[1]);
      const netClean = parts[0].replace(/^\[|\]$/g, '');
      const netV4 = parseIpv4Bytes(netClean);
      if (netV4) {
        const targetV4 = clientV4 || unwrappedV4;
        if (targetV4 && matchCidrBytes(targetV4, netV4, prefixLen)) return true;
        continue;
      }
      const netV6 = ipv6ToBytes(netClean);
      if (netV6 && clientV6 && matchCidrBytes(clientV6, netV6, prefixLen)) return true;
      continue;
    }

    const entryClean = entry.replace(/^\[|\]$/g, '');
    if (cleanIp === entryClean) return true;

    const entryV4 = parseIpv4Bytes(entryClean);
    if (entryV4) {
      const targetV4 = clientV4 || unwrappedV4;
      if (targetV4 && matchCidrBytes(targetV4, entryV4, 32)) return true;
      continue;
    }
    const entryV6 = ipv6ToBytes(entryClean);
    if (entryV6 && clientV6 && matchCidrBytes(clientV6, entryV6, 128)) return true;

    if ((entryClean.endsWith('.') || entryClean.endsWith(':')) && cleanIp.startsWith(entryClean)) {
      return true;
    }
  }
  return false;
}

function checkOwnerPolicy(request: Request, cfg: RuntimeConfig, clientIp: string): boolean {
  if (cfg.allowedCountries.length > 0) {
    const cfCountry = String(
      (request as unknown as { cf?: { country?: string } }).cf?.country ||
        request.headers.get('CF-IPCountry') ||
        ''
    )
      .trim()
      .toUpperCase();
    if (!cfCountry || !cfg.allowedCountries.includes(cfCountry)) {
      return false;
    }
  }
  if (cfg.allowedIps.length > 0) {
    if (!matchesAllowedIp(clientIp, cfg.allowedIps)) {
      return false;
    }
  }
  return true;
}

// ---------------- Admin & Subscription HTTP Handlers ----------------

async function readBoundedJson(
  request: Request,
  maxBytes: number
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; status: number; error: string }> {
  const cl = Number(request.headers.get('content-length') || '0');
  if (Number.isFinite(cl) && cl > maxBytes) {
    return { ok: false, status: 413, error: 'Payload too large' };
  }
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > maxBytes) {
    return { ok: false, status: 413, error: 'Payload too large' };
  }
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, status: 400, error: 'Invalid JSON object' };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return { ok: false, status: 400, error: 'Invalid JSON body' };
  }
}

async function handleAdminApi(
  request: Request,
  url: URL,
  env: Env,
  cfg: RuntimeConfig,
  clientIp: string
): Promise<Response> {
  if (request.method !== 'POST') {
    return Response.json(
      { ok: false, error: 'Method not allowed' },
      { status: 405, headers: { 'cache-control': 'no-store' } }
    );
  }

  const parsedBody = await readBoundedJson(request, ADMIN_MAX_BODY_BYTES);
  if (!parsedBody.ok) {
    return Response.json(
      { ok: false, error: parsedBody.error },
      { status: parsedBody.status, headers: { 'cache-control': 'no-store' } }
    );
  }
  const body = parsedBody.data;

  if (body.action === 'login') {
    const now = Date.now();
    const lock = checkAdminLockout(clientIp, now);
    if (lock.locked) {
      return Response.json(
        { ok: false, error: 'Too many failed login attempts. Try again later.' },
        {
          status: 429,
          headers: {
            'retry-after': String(lock.retryAfterSec),
            'cache-control': 'no-store',
          },
        }
      );
    }

    const pwd = typeof body.password === 'string' ? body.password.trim() : '';
    const valid = Boolean(cfg.adminPassword) && Boolean(pwd) && timingSafeEqualStr(pwd, cfg.adminPassword);
    if (!valid) {
      recordAdminLoginFailure(clientIp, now);
      return Response.json(
        { ok: false, error: 'Invalid admin password' },
        { status: 401, headers: { 'cache-control': 'no-store' } }
      );
    }

    clearAdminLoginFailures(clientIp);
    const sessionToken = await issueSessionToken(cfg.adminPassword);
    return Response.json(
      {
        ok: true,
        session_token: sessionToken,
        config: {
          host: cfg.host,
          uuid: cfg.uuid,
          sub_token: cfg.hasDedicatedSubToken ? cfg.subToken : '',
          effective_sub_token: cfg.subToken,
          sub_enabled: cfg.subEnabled,
          tunnel_enabled: cfg.tunnelEnabled,
          admin_path: cfg.adminPath,
          ws_path: cfg.wsPath,
          strict_ws_path: cfg.strictWsPath,
          proxy_ip: cfg.proxyIP,
          outbound_proxy: cfg.outboundProxy,
          node_prefix: cfg.nodePrefix,
          disguise_url: cfg.disguiseUrl,
          allowed_countries: cfg.allowedCountries,
          allowed_ips: cfg.allowedIps,
          blocked_ports: cfg.blockedPorts,
          ech: cfg.ech,
          endpoints: cfg.endpoints,
          kv_bound: cfg.kvBound,
        },
      },
      { headers: { 'cache-control': 'no-store' } }
    );
  }

  if (!(await verifyAdminBearer(request, cfg))) {
    return Response.json(
      { ok: false, error: 'Unauthorized' },
      { status: 401, headers: { 'cache-control': 'no-store' } }
    );
  }

  if (body.action === 'save') {
    if (!env?.KV) {
      return Response.json(
        { ok: false, error: 'KV namespace is not bound to this Worker' },
        { status: 400, headers: { 'cache-control': 'no-store' } }
      );
    }

    let existing: Partial<EdgeMetaConfig> = {};
    try {
      const raw = await env.KV.get('meta');
      if (raw) existing = JSON.parse(raw) as Partial<EdgeMetaConfig>;
    } catch {
      existing = {};
    }

    const nextEndpoints =
      typeof body.endpoints_text === 'string' ? parseEndpointsText(body.endpoints_text) : [];
    const nextPassword =
      typeof body.new_password === 'string' && body.new_password.trim()
        ? body.new_password.trim()
        : cfg.adminPassword;

    let nextWsPath = cfg.wsPath;
    if (typeof body.ws_path === 'string') {
      try {
        nextWsPath = normalizeWsPath(body.ws_path);
      } catch {
        return Response.json(
          { ok: false, error: 'Invalid WebSocket path' },
          { status: 400, headers: { 'cache-control': 'no-store' } }
        );
      }
    }

    let nextAdminPath = cfg.adminPath;
    if (typeof body.admin_path === 'string') {
      try {
        nextAdminPath = normalizeAdminPath(body.admin_path);
      } catch (err) {
        return Response.json(
          { ok: false, error: err instanceof Error ? err.message : 'Invalid admin path' },
          { status: 400, headers: { 'cache-control': 'no-store' } }
        );
      }
    }

    let nextSubToken = cfg.hasDedicatedSubToken ? cfg.subToken : '';
    if (typeof body.sub_token === 'string') {
      const trimmedSub = body.sub_token.trim();
      if (trimmedSub && (/[\s\x00-\x1f\x7f"'<>]/.test(trimmedSub) || trimmedSub.length > 128)) {
        return Response.json(
          { ok: false, error: 'Invalid subscription token format' },
          { status: 400, headers: { 'cache-control': 'no-store' } }
        );
      }
      nextSubToken = trimmedSub;
    }

    let nextDisguise = cfg.disguiseUrl;
    if (typeof body.disguise_url === 'string') {
      const trimmed = body.disguise_url.trim();
      if (trimmed) {
        let parsedUrl: URL;
        try {
          parsedUrl = new URL(trimmed);
        } catch {
          return Response.json(
            { ok: false, error: 'Disguise URL must be a valid https:// URL' },
            { status: 400, headers: { 'cache-control': 'no-store' } }
          );
        }
        const targetPort = Number(parsedUrl.port) || 443;
        const fw = checkDestinationFirewall(parsedUrl.hostname, targetPort, {
          selfHosts: [url.hostname, cfg.host],
        });
        if (parsedUrl.protocol !== 'https:' || fw.blocked) {
          return Response.json(
            { ok: false, error: 'Disguise URL must target a public https:// host (non-self, non-private)' },
            { status: 400, headers: { 'cache-control': 'no-store' } }
          );
        }
      }
      nextDisguise = trimmed;
    }

    const nextTunnelEnabled =
      typeof body.tunnel_enabled === 'boolean' ? body.tunnel_enabled : cfg.tunnelEnabled;
    const nextSubEnabled =
      typeof body.sub_enabled === 'boolean' ? body.sub_enabled : cfg.subEnabled;
    const nextStrictWsPath =
      typeof body.strict_ws_path === 'boolean' ? body.strict_ws_path : cfg.strictWsPath;

    const nextAllowedCountries =
      body.allowed_countries !== undefined
        ? normalizeCountryList(body.allowed_countries)
        : cfg.allowedCountries;
    const nextAllowedIps =
      body.allowed_ips !== undefined ? normalizeIpAllowList(body.allowed_ips) : cfg.allowedIps;
    const nextBlockedPorts =
      body.blocked_ports !== undefined ? normalizeBlockedPorts(body.blocked_ports) : undefined;

    const updated: EdgeMetaConfig = {
      ...existing,
      uuid: cfg.uuid,
      admin_password: nextPassword,
      admin_path: nextAdminPath,
      sub_token: nextSubToken,
      sub_enabled: nextSubEnabled,
      tunnel_enabled: nextTunnelEnabled,
      proxy_ip: typeof body.proxy_ip === 'string' ? body.proxy_ip.trim() : cfg.proxyIP,
      outbound_proxy:
        typeof body.outbound_proxy === 'string' ? body.outbound_proxy.trim() : cfg.outboundProxy,
      ws_path: nextWsPath,
      strict_ws_path: nextStrictWsPath,
      node_prefix:
        typeof body.node_prefix === 'string' && body.node_prefix.trim()
          ? body.node_prefix.trim().slice(0, 32)
          : cfg.nodePrefix,
      disguise_url: nextDisguise,
      owner_policy: {
        allowed_countries: nextAllowedCountries,
        allowed_ips: nextAllowedIps,
        ...(nextBlockedPorts ? { blocked_ports: nextBlockedPorts } : existing.owner_policy?.blocked_ports ? { blocked_ports: existing.owner_policy.blocked_ports } : {}),
      },
      ...(nextBlockedPorts ? { blocked_ports: nextBlockedPorts } : {}),
      ech: {
        enabled: typeof body.ech_enabled === 'boolean' ? body.ech_enabled : cfg.ech.enabled,
        dns: cfg.ech.dns,
        sni: cfg.ech.sni,
      },
      endpoints: nextEndpoints.length > 0 ? nextEndpoints : cfg.endpoints,
      updated_at: new Date().toISOString(),
    };
    delete updated.allowed_countries;
    delete updated.allowed_ips;

    await env.KV.put('meta', JSON.stringify(updated));
    invalidateKvCache();

    const newSessionToken =
      nextPassword !== cfg.adminPassword ? await issueSessionToken(nextPassword) : undefined;

    return Response.json(
      {
        ok: true,
        message: 'Written to Workers KV. Active immediately without redeploying.',
        session_token: newSessionToken,
        admin_path: nextAdminPath,
        effective_sub_token: nextSubToken || cfg.uuid,
      },
      { headers: { 'cache-control': 'no-store' } }
    );
  }

  return Response.json(
    { ok: false, error: 'Unsupported action' },
    { status: 400, headers: { 'cache-control': 'no-store' } }
  );
}

function buildSubscriptionResponse(request: Request, url: URL, cfg: RuntimeConfig): Response {
  const ua = (request.headers.get('User-Agent') || '').toLowerCase();
  let target = (url.searchParams.get('target') || '').toLowerCase();
  if (!target) {
    if (ua.includes('clash') || ua.includes('mihomo') || ua.includes('meta') || ua.includes('flclash') || ua.includes('stash')) {
      target = 'clash';
    } else if (ua.includes('sing-box') || ua.includes('singbox') || ua.includes('sfa') || ua.includes('sfi')) {
      target = 'singbox';
    } else {
      target = 'base64';
    }
  }

  const subParams = {
    host: cfg.host,
    uuid: cfg.uuid,
    wsPath: cfg.wsPath,
    nodePrefix: cfg.nodePrefix,
    endpoints: cfg.endpoints,
    ech: cfg.ech,
  };

  if (target === 'clash') {
    return new Response(buildClashYaml(subParams), {
      headers: {
        'content-type': 'text/yaml; charset=utf-8',
        'content-disposition': 'attachment; filename="cfcat-clash.yaml"',
        'profile-update-interval': '12',
        'cache-control': 'no-store',
      },
    });
  }
  if (target === 'singbox' || target === 'sing-box') {
    return new Response(buildSingboxJson(subParams), {
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'content-disposition': 'attachment; filename="cfcat-singbox.json"',
        'profile-update-interval': '12',
        'cache-control': 'no-store',
      },
    });
  }
  return new Response(buildBase64Sub(subParams), {
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'profile-update-interval': '12',
      'cache-control': 'no-store',
    },
  });
}

// ---------------- Outbound Chaining: SOCKS5 (IPv4 + Domain + IPv6) & HTTP CONNECT ----------------

export interface ParsedOutboundProxy {
  type: 'socks5' | 'http';
  tls: boolean;
  host: string;
  port: number;
  username: string;
  password: string;
}

export function parseOutboundProxy(raw: string): ParsedOutboundProxy | null {
  if (!raw || !raw.trim()) return null;
  let str = raw.trim();
  if (!/^[a-z0-9]+:\/\//i.test(str)) {
    str = `socks5://${str}`;
  }
  let u: URL;
  try {
    u = new URL(str);
  } catch {
    return null;
  }
  const scheme = u.protocol.replace(':', '').toLowerCase();
  if (!['socks5', 'socks5h', 'http', 'https'].includes(scheme)) return null;
  const host = u.hostname.replace(/^\[|\]$/g, '').trim();
  const port = u.port
    ? Number(u.port)
    : scheme.startsWith('socks')
      ? 1080
      : scheme === 'https'
        ? 443
        : 80;
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;

  let username = '';
  let password = '';
  try {
    username = decodeURIComponent(u.username || '');
    password = decodeURIComponent(u.password || '');
  } catch {
    return null;
  }
  return {
    type: scheme.startsWith('socks') ? 'socks5' : 'http',
    tls: scheme === 'https',
    host,
    port,
    username,
    password,
  };
}

function safeCloseSocket(socket: Socket | null | undefined): void {
  if (!socket) return;
  try {
    void socket.close().catch(() => {});
  } catch {
    // ignore
  }
}

async function writeToSocket(socket: Socket, data: Uint8Array): Promise<void> {
  if (data.byteLength === 0) return;
  const writer = socket.writable.getWriter();
  try {
    await writer.write(data);
  } finally {
    try {
      writer.releaseLock();
    } catch {
      // ignore
    }
  }
}

async function withDeadline<T>(promise: Promise<T>, deadline: number, sock: Socket): Promise<T> {
  const remaining = deadline - Date.now();
  if (remaining <= 0) {
    safeCloseSocket(sock);
    throw new Error('Outbound proxy handshake timed out');
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          safeCloseSocket(sock);
          reject(new Error('Outbound proxy handshake timed out'));
        }, remaining);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function readExact(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  count: number,
  carry: { buf: Uint8Array },
  deadline: number,
  sock: Socket,
  maxCarry = PROXY_MAX_CARRY_BYTES
): Promise<Uint8Array> {
  if (count > maxCarry) {
    throw new Error('Proxy handshake requested oversized read');
  }
  while (carry.buf.length < count) {
    const { value, done } = await withDeadline(reader.read(), deadline, sock);
    if (done || !value) throw new Error('Proxy closed during handshake');
    const chunk = new Uint8Array(value);
    if (carry.buf.length + chunk.length > maxCarry) {
      throw new Error('Proxy handshake buffer exceeded limit');
    }
    const merged = new Uint8Array(carry.buf.length + chunk.length);
    merged.set(carry.buf, 0);
    merged.set(chunk, carry.buf.length);
    carry.buf = merged;
  }
  const out = carry.buf.slice(0, count);
  carry.buf = carry.buf.slice(count);
  return out;
}

async function connectViaSocks5(
  proxyCfg: ParsedOutboundProxy,
  addressType: number,
  targetHost: string,
  targetPort: number
): Promise<{ socket: Socket; leftover: Uint8Array }> {
  const connectFn = await getCloudflareConnect();
  const sock = connectFn({ hostname: proxyCfg.host, port: proxyCfg.port });
  const writer = sock.writable.getWriter();
  const reader = sock.readable.getReader();
  const carry = { buf: new Uint8Array(0) };
  const deadline = Date.now() + PROXY_HANDSHAKE_TIMEOUT_MS;
  let handshakeOk = false;

  try {
    const hasAuth = Boolean(proxyCfg.username || proxyCfg.password);
    await withDeadline(
      writer.write(hasAuth ? new Uint8Array([5, 2, 0, 2]) : new Uint8Array([5, 1, 0])),
      deadline,
      sock
    );
    const greet = await readExact(reader, 2, carry, deadline, sock);
    if (greet[0] !== 5 || greet[1] === 0xff) throw new Error('SOCKS5 greeting rejected');

    if (greet[1] === 2) {
      const enc = new TextEncoder();
      const uBytes = enc.encode(proxyCfg.username);
      const pBytes = enc.encode(proxyCfg.password);
      if (uBytes.length > 255 || pBytes.length > 255) {
        throw new Error('SOCKS5 credentials exceed 255 bytes');
      }
      const authReq = new Uint8Array(3 + uBytes.length + pBytes.length);
      authReq[0] = 1;
      authReq[1] = uBytes.length;
      authReq.set(uBytes, 2);
      authReq[2 + uBytes.length] = pBytes.length;
      authReq.set(pBytes, 3 + uBytes.length);
      await withDeadline(writer.write(authReq), deadline, sock);
      const authResp = await readExact(reader, 2, carry, deadline, sock);
      if (authResp[1] !== 0) throw new Error('SOCKS5 authentication failed');
    } else if (greet[1] !== 0) {
      throw new Error(`Unsupported SOCKS5 auth method ${greet[1]}`);
    }

    let addrBytes: Uint8Array;
    let atyp = 3;
    if (addressType === 1) {
      const v4 = parseIpv4Bytes(targetHost);
      if (!v4) throw new Error('Invalid IPv4 target for SOCKS5');
      atyp = 1;
      addrBytes = v4;
    } else if (addressType === 3) {
      const v6 = ipv6ToBytes(targetHost);
      if (v6) {
        atyp = 4;
        addrBytes = v6;
      } else {
        const hostBytes = new TextEncoder().encode(targetHost);
        if (hostBytes.length === 0 || hostBytes.length > 255) {
          throw new Error('Invalid target host length for SOCKS5');
        }
        atyp = 3;
        addrBytes = new Uint8Array(1 + hostBytes.length);
        addrBytes[0] = hostBytes.length;
        addrBytes.set(hostBytes, 1);
      }
    } else {
      const hostBytes = new TextEncoder().encode(targetHost);
      if (hostBytes.length === 0 || hostBytes.length > 255) {
        throw new Error('Invalid target host length for SOCKS5');
      }
      atyp = 3;
      addrBytes = new Uint8Array(1 + hostBytes.length);
      addrBytes[0] = hostBytes.length;
      addrBytes.set(hostBytes, 1);
    }

    const req = new Uint8Array(4 + addrBytes.length + 2);
    req[0] = 5;
    req[1] = 1;
    req[2] = 0;
    req[3] = atyp;
    req.set(addrBytes, 4);
    req[4 + addrBytes.length] = (targetPort >> 8) & 0xff;
    req[5 + addrBytes.length] = targetPort & 0xff;
    await withDeadline(writer.write(req), deadline, sock);

    const head = await readExact(reader, 4, carry, deadline, sock);
    if (head[0] !== 5 || head[1] !== 0) throw new Error(`SOCKS5 connect rejected (${head[1]})`);
    if (head[3] === 1) await readExact(reader, 6, carry, deadline, sock);
    else if (head[3] === 4) await readExact(reader, 18, carry, deadline, sock);
    else if (head[3] === 3) {
      const lenB = await readExact(reader, 1, carry, deadline, sock);
      await readExact(reader, lenB[0] + 2, carry, deadline, sock);
    } else {
      throw new Error(`Unsupported SOCKS5 reply ATYP ${head[3]}`);
    }
    handshakeOk = true;
    return { socket: sock, leftover: carry.buf };
  } finally {
    try {
      writer.releaseLock();
    } catch {
      // ignore
    }
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
    if (!handshakeOk) {
      safeCloseSocket(sock);
    }
  }
}

async function connectViaHttpProxy(
  proxyCfg: ParsedOutboundProxy,
  targetHost: string,
  targetPort: number
): Promise<{ socket: Socket; leftover: Uint8Array }> {
  const connectFn = await getCloudflareConnect();
  const sock = connectFn(
    { hostname: proxyCfg.host, port: proxyCfg.port },
    proxyCfg.tls ? { secureTransport: 'on' } : undefined
  );
  const writer = sock.writable.getWriter();
  const reader = sock.readable.getReader();
  const carry = { buf: new Uint8Array(0) };
  const deadline = Date.now() + PROXY_HANDSHAKE_TIMEOUT_MS;
  let handshakeOk = false;

  try {
    const dest = targetHost.includes(':') ? `[${targetHost}]:${targetPort}` : `${targetHost}:${targetPort}`;
    const lines = [`CONNECT ${dest} HTTP/1.1`, `Host: ${dest}`];
    if (proxyCfg.username || proxyCfg.password) {
      lines.push(`Proxy-Authorization: Basic ${btoa(`${proxyCfg.username}:${proxyCfg.password}`)}`);
    }
    lines.push('Proxy-Connection: Keep-Alive', '', '');
    await withDeadline(writer.write(new TextEncoder().encode(lines.join('\r\n'))), deadline, sock);

    let sepIdx = -1;
    while (sepIdx === -1) {
      const { value, done } = await withDeadline(reader.read(), deadline, sock);
      if (done || !value) throw new Error('HTTP proxy closed during CONNECT');
      const chunk = new Uint8Array(value);
      if (carry.buf.length + chunk.length > PROXY_MAX_CARRY_BYTES) {
        throw new Error('HTTP proxy handshake buffer exceeded limit');
      }
      const merged = new Uint8Array(carry.buf.length + chunk.length);
      merged.set(carry.buf, 0);
      merged.set(chunk, carry.buf.length);
      carry.buf = merged;
      for (let i = 0; i <= carry.buf.length - 4; i++) {
        if (
          carry.buf[i] === 13 &&
          carry.buf[i + 1] === 10 &&
          carry.buf[i + 2] === 13 &&
          carry.buf[i + 3] === 10
        ) {
          sepIdx = i;
          break;
        }
      }
      if (sepIdx === -1 && carry.buf.length > 8192) {
        throw new Error('HTTP proxy response header too large');
      }
    }
    if (sepIdx > 8192) {
      throw new Error('HTTP proxy response header too large');
    }
    const statusLine = new TextDecoder().decode(carry.buf.subarray(0, sepIdx)).split('\r\n')[0] || '';
    if (!/\s200\b/.test(statusLine)) throw new Error(`HTTP proxy rejected: ${statusLine}`);
    carry.buf = carry.buf.slice(sepIdx + 4);
    handshakeOk = true;
    return { socket: sock, leftover: carry.buf };
  } finally {
    try {
      writer.releaseLock();
    } catch {
      // ignore
    }
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
    if (!handshakeOk) {
      safeCloseSocket(sock);
    }
  }
}

// ---------------- VLESS over WebSocket Core ----------------

const BYTE_TO_HEX = Array.from({ length: 256 }, (_, i) => (i + 0x100).toString(16).slice(1));

function stringifyUUID(arr: Uint8Array): string {
  return (
    BYTE_TO_HEX[arr[0]] + BYTE_TO_HEX[arr[1]] + BYTE_TO_HEX[arr[2]] + BYTE_TO_HEX[arr[3]] + '-' +
    BYTE_TO_HEX[arr[4]] + BYTE_TO_HEX[arr[5]] + '-' +
    BYTE_TO_HEX[arr[6]] + BYTE_TO_HEX[arr[7]] + '-' +
    BYTE_TO_HEX[arr[8]] + BYTE_TO_HEX[arr[9]] + '-' +
    BYTE_TO_HEX[arr[10]] + BYTE_TO_HEX[arr[11]] + BYTE_TO_HEX[arr[12]] + BYTE_TO_HEX[arr[13]] +
    BYTE_TO_HEX[arr[14]] + BYTE_TO_HEX[arr[15]]
  ).toLowerCase();
}

function base64ToArrayBuffer(base64Str: string): { earlyData: ArrayBuffer | null; error: Error | null } {
  if (!base64Str) return { earlyData: null, error: null };
  try {
    const normalized = base64Str.replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(normalized);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return { earlyData: bytes.buffer, error: null };
  } catch (err) {
    return { earlyData: null, error: err instanceof Error ? err : new Error(String(err)) };
  }
}

function safeCloseWebSocket(socket: WebSocket): void {
  try {
    if (socket.readyState === WS_READY_STATE_OPEN || socket.readyState === WS_READY_STATE_CLOSING) {
      socket.close();
    }
  } catch {
    // ignore
  }
}

function makeReadableWebSocketStream(
  webSocketServer: WebSocket,
  earlyDataHeader: string,
  onClose?: () => void
): ReadableStream<ArrayBuffer> {
  let closed = false;
  return new ReadableStream<ArrayBuffer>({
    start(controller) {
      webSocketServer.addEventListener('message', (event) => {
        if (closed) return;
        try {
          const data = event.data;
          if (data instanceof ArrayBuffer) {
            controller.enqueue(data);
          } else if (ArrayBuffer.isView(data)) {
            controller.enqueue(
              data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer
            );
          } else if (typeof data === 'string') {
            controller.enqueue(new TextEncoder().encode(data).buffer);
          }
        } catch {
          // ignore enqueue after close
        }
      });
      webSocketServer.addEventListener('close', () => {
        if (closed) return;
        closed = true;
        onClose?.();
        safeCloseWebSocket(webSocketServer);
        try {
          controller.close();
        } catch {
          // ignore
        }
      });
      webSocketServer.addEventListener('error', (err) => {
        if (closed) return;
        closed = true;
        onClose?.();
        try {
          controller.error(err);
        } catch {
          // ignore
        }
      });
      const { earlyData, error } = base64ToArrayBuffer(earlyDataHeader);
      if (error) {
        closed = true;
        try {
          controller.error(error);
        } catch {
          // ignore
        }
      } else if (earlyData) {
        try {
          controller.enqueue(earlyData);
        } catch {
          // ignore
        }
      }
    },
    cancel() {
      if (closed) return;
      closed = true;
      onClose?.();
      safeCloseWebSocket(webSocketServer);
    },
  });
}

export type ParseVlessHeaderResult =
  | {
      hasError: true;
      message: string;
      reason:
        | 'short_header'
        | 'invalid_uuid'
        | 'truncated'
        | 'invalid_command'
        | 'invalid_port'
        | 'invalid_address_type'
        | 'empty_address';
    }
  | {
      hasError: false;
      addressType: number;
      addressRemote: string;
      portRemote: number;
      rawDataIndex: number;
      vlessVersion: Uint8Array;
      isUDP: boolean;
    };

export function parseVlessHeader(
  vlessBuffer: ArrayBuffer | Uint8Array,
  userUUID: string
): ParseVlessHeaderResult {
  const bytes = vlessBuffer instanceof Uint8Array ? vlessBuffer : new Uint8Array(vlessBuffer);
  const len = bytes.byteLength;
  if (len < 24) {
    return { hasError: true, message: 'Invalid VLESS header length', reason: 'short_header' };
  }

  const version = bytes.slice(0, 1);
  const rawUuid = stringifyUUID(bytes.subarray(1, 17));
  if (!userUUID || !timingSafeEqualStr(rawUuid, userUUID.trim().toLowerCase())) {
    return { hasError: true, message: 'Invalid UUID', reason: 'invalid_uuid' };
  }

  const optLength = bytes[17];
  const commandIndex = 18 + optLength;
  // Require command(1) + port(2) + addressType(1) = 4 bytes minimum after options
  if (commandIndex + 4 > len) {
    return { hasError: true, message: 'Truncated VLESS header options', reason: 'truncated' };
  }

  const command = bytes[commandIndex];
  let isUDP = false;
  if (command === 1) isUDP = false;
  else if (command === 2) isUDP = true;
  else {
    return { hasError: true, message: `Unsupported VLESS command ${command}`, reason: 'invalid_command' };
  }

  const portIndex = commandIndex + 1;
  const portRemote = (bytes[portIndex] << 8) | bytes[portIndex + 1];
  if (portRemote < 1 || portRemote > 65535) {
    return { hasError: true, message: `Invalid remote port ${portRemote}`, reason: 'invalid_port' };
  }

  const addressIndex = portIndex + 2;
  const addressType = bytes[addressIndex];
  let addressLength = 0;
  let addressValueIndex = addressIndex + 1;
  let addressValue = '';

  switch (addressType) {
    case 1: {
      addressLength = 4;
      if (addressValueIndex + addressLength > len) {
        return { hasError: true, message: 'Truncated IPv4 address', reason: 'truncated' };
      }
      addressValue = `${bytes[addressValueIndex]}.${bytes[addressValueIndex + 1]}.${bytes[addressValueIndex + 2]}.${bytes[addressValueIndex + 3]}`;
      break;
    }
    case 2: {
      if (addressValueIndex + 1 > len) {
        return { hasError: true, message: 'Truncated domain length', reason: 'truncated' };
      }
      addressLength = bytes[addressValueIndex];
      addressValueIndex += 1;
      if (addressLength === 0 || addressValueIndex + addressLength > len) {
        return { hasError: true, message: 'Truncated or empty domain address', reason: 'truncated' };
      }
      addressValue = new TextDecoder().decode(
        bytes.subarray(addressValueIndex, addressValueIndex + addressLength)
      );
      break;
    }
    case 3: {
      addressLength = 16;
      if (addressValueIndex + addressLength > len) {
        return { hasError: true, message: 'Truncated IPv6 address', reason: 'truncated' };
      }
      const parts: string[] = [];
      for (let i = 0; i < 8; i++) {
        const hi = bytes[addressValueIndex + i * 2];
        const lo = bytes[addressValueIndex + i * 2 + 1];
        parts.push(((hi << 8) | lo).toString(16));
      }
      addressValue = parts.join(':');
      break;
    }
    default:
      return {
        hasError: true,
        message: `Invalid addressType ${addressType}`,
        reason: 'invalid_address_type',
      };
  }

  if (!addressValue || /[\s\x00-\x1f\x7f]/.test(addressValue)) {
    return { hasError: true, message: 'Empty or invalid remote address', reason: 'empty_address' };
  }

  return {
    hasError: false,
    addressType,
    addressRemote: addressValue,
    portRemote,
    rawDataIndex: addressValueIndex + addressLength,
    vlessVersion: version,
    isUDP,
  };
}

export function parseUdpFrames(chunk: ArrayBuffer | Uint8Array): Uint8Array[] {
  const bytes = chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk);
  const len = bytes.byteLength;
  const frames: Uint8Array[] = [];
  let index = 0;
  while (index < len) {
    if (index + 2 > len) break;
    const udpPacketLength = (bytes[index] << 8) | bytes[index + 1];
    if (udpPacketLength === 0 || index + 2 + udpPacketLength > len) break;
    frames.push(bytes.slice(index + 2, index + 2 + udpPacketLength));
    index += 2 + udpPacketLength;
  }
  return frames;
}

function pickProxyIpTarget(proxyIPStr: string, fallbackPort: number): { host: string; port: number } | null {
  const candidates = String(proxyIPStr || '')
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (!candidates.length) return null;
  const picked = candidates[Math.floor(Math.random() * candidates.length)];

  if (picked.startsWith('[') && picked.includes(']:')) {
    const idx = picked.lastIndexOf(']:');
    const p = Number(picked.slice(idx + 2));
    if (Number.isInteger(p) && p > 0 && p <= 65535) {
      return { host: picked.slice(1, idx), port: p };
    }
  }
  const idx = picked.lastIndexOf(':');
  if (idx > 0 && !picked.endsWith(']') && picked.indexOf(':') === idx) {
    const p = Number(picked.slice(idx + 1));
    if (Number.isInteger(p) && p > 0 && p <= 65535) {
      return { host: picked.slice(0, idx), port: p };
    }
  }
  return { host: picked.replace(/^\[|\]$/g, ''), port: fallbackPort || 443 };
}

async function remoteSocketToWS(
  remoteSocket: Socket,
  webSocket: WebSocket,
  vlessResponseHeader: Uint8Array | null,
  retry: (() => Promise<void>) | null
): Promise<void> {
  let header = vlessResponseHeader;
  let hasIncomingData = false;

  await remoteSocket.readable
    .pipeTo(
      new WritableStream<Uint8Array>({
        async write(chunk) {
          hasIncomingData = true;
          if (webSocket.readyState !== WS_READY_STATE_OPEN) {
            throw new Error('WebSocket closed');
          }
          if (header) {
            const merged = new Uint8Array(header.length + chunk.byteLength);
            merged.set(header, 0);
            merged.set(new Uint8Array(chunk), header.length);
            webSocket.send(merged.buffer);
            header = null;
          } else {
            webSocket.send(chunk);
          }
        },
      })
    )
    .catch(() => {
      // Handled below via retry or socket/WS cleanup
    });

  safeCloseSocket(remoteSocket);
  if (!hasIncomingData && retry) {
    await retry();
    return;
  }
  safeCloseWebSocket(webSocket);
}

async function handleTCPOutBound(
  remoteSocketWrapper: { value: Socket | null },
  addressType: number,
  addressRemote: string,
  portRemote: number,
  rawClientData: ArrayBuffer,
  webSocket: WebSocket,
  vlessResponseHeader: Uint8Array,
  cfg: RuntimeConfig,
  requestHostname: string
): Promise<void> {
  // Mandatory Destination Firewall BEFORE direct connect OR SOCKS5/HTTP outbound chaining
  const fw = checkDestinationFirewall(addressRemote, portRemote, {
    selfHosts: [requestHostname, cfg.host],
    blockedPorts: cfg.blockedPorts,
  });
  if (fw.blocked) {
    throw new Error(`Destination blocked by firewall: ${fw.reason}`);
  }

  const outboundCfg = parseOutboundProxy(cfg.outboundProxy);
  if (outboundCfg) {
    const conn =
      outboundCfg.type === 'socks5'
        ? await connectViaSocks5(outboundCfg, addressType, addressRemote, portRemote)
        : await connectViaHttpProxy(outboundCfg, addressRemote, portRemote);
    remoteSocketWrapper.value = conn.socket;
    if (rawClientData.byteLength > 0) {
      await writeToSocket(conn.socket, new Uint8Array(rawClientData));
    }

    let header: Uint8Array | null = vlessResponseHeader;
    if (conn.leftover.length > 0 && webSocket.readyState === WS_READY_STATE_OPEN) {
      const merged = new Uint8Array(header.length + conn.leftover.length);
      merged.set(header, 0);
      merged.set(conn.leftover, header.length);
      webSocket.send(merged.buffer);
      header = null;
    }
    void remoteSocketToWS(conn.socket, webSocket, header, null).catch(() => {
      safeCloseSocket(conn.socket);
      safeCloseWebSocket(webSocket);
    });
    return;
  }

  async function connectAndWrite(address: string, port: number): Promise<Socket> {
    const connectFn = await getCloudflareConnect();
    if (remoteSocketWrapper.value) {
      safeCloseSocket(remoteSocketWrapper.value);
      remoteSocketWrapper.value = null;
    }
    const tcpSocket = connectFn({ hostname: address, port });
    remoteSocketWrapper.value = tcpSocket;
    if (rawClientData.byteLength > 0) {
      await writeToSocket(tcpSocket, new Uint8Array(rawClientData));
    }
    return tcpSocket;
  }

  async function retryWithProxyIP(): Promise<void> {
    const target = pickProxyIpTarget(cfg.proxyIP, portRemote);
    if (!target) {
      safeCloseSocket(remoteSocketWrapper.value);
      remoteSocketWrapper.value = null;
      safeCloseWebSocket(webSocket);
      return;
    }
    const proxyFw = checkDestinationFirewall(target.host, target.port, {
      selfHosts: [requestHostname, cfg.host],
      blockedPorts: [],
    });
    if (proxyFw.blocked) {
      safeCloseSocket(remoteSocketWrapper.value);
      remoteSocketWrapper.value = null;
      safeCloseWebSocket(webSocket);
      return;
    }
    try {
      const tcpSocket = await connectAndWrite(target.host, target.port);
      void remoteSocketToWS(tcpSocket, webSocket, vlessResponseHeader, null).catch(() => {
        safeCloseSocket(tcpSocket);
        safeCloseWebSocket(webSocket);
      });
    } catch {
      safeCloseSocket(remoteSocketWrapper.value);
      remoteSocketWrapper.value = null;
      safeCloseWebSocket(webSocket);
    }
  }

  try {
    const tcpSocket = await connectAndWrite(addressRemote, portRemote);
    void remoteSocketToWS(tcpSocket, webSocket, vlessResponseHeader, retryWithProxyIP).catch(() => {
      safeCloseSocket(tcpSocket);
      safeCloseWebSocket(webSocket);
    });
  } catch {
    await retryWithProxyIP();
  }
}

async function handleUDPOutBound(webSocket: WebSocket, vlessResponseHeader: Uint8Array) {
  let headerSent = false;
  const transformStream = new TransformStream<ArrayBuffer, Uint8Array>({
    transform(chunk, controller) {
      const frames = parseUdpFrames(chunk);
      for (const frame of frames) {
        if (frame.byteLength > 0 && frame.byteLength <= 4096) {
          controller.enqueue(frame);
        }
      }
    },
  });

  transformStream.readable
    .pipeTo(
      new WritableStream<Uint8Array>({
        async write(chunk) {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), DOH_TIMEOUT_MS);
          try {
            const resp = await fetch('https://1.1.1.1/dns-query', {
              method: 'POST',
              headers: { 'content-type': 'application/dns-message' },
              body: chunk as unknown as BodyInit,
              signal: ctrl.signal,
            });
            if (!resp.ok) return;
            const dnsResult = new Uint8Array(await resp.arrayBuffer());
            if (dnsResult.byteLength === 0 || dnsResult.byteLength > 65535) return;
            const lenBuf = new Uint8Array([
              (dnsResult.byteLength >> 8) & 0xff,
              dnsResult.byteLength & 0xff,
            ]);
            if (webSocket.readyState === WS_READY_STATE_OPEN) {
              if (!headerSent) {
                const packet = new Uint8Array(
                  vlessResponseHeader.length + lenBuf.length + dnsResult.length
                );
                packet.set(vlessResponseHeader, 0);
                packet.set(lenBuf, vlessResponseHeader.length);
                packet.set(dnsResult, vlessResponseHeader.length + lenBuf.length);
                webSocket.send(packet.buffer);
                headerSent = true;
              } else {
                const packet = new Uint8Array(lenBuf.length + dnsResult.length);
                packet.set(lenBuf, 0);
                packet.set(dnsResult, lenBuf.length);
                webSocket.send(packet.buffer);
              }
            }
          } catch {
            // Drop failed DoH query cleanly without crashing isolate
          } finally {
            clearTimeout(timer);
          }
        },
      })
    )
    .catch(() => {});

  const writer = transformStream.writable.getWriter();
  let closed = false;
  return {
    write(chunk: ArrayBuffer) {
      if (closed) return;
      void writer.write(chunk).catch(() => {});
    },
    close() {
      if (closed) return;
      closed = true;
      void writer
        .close()
        .catch(() => {})
        .finally(() => {
          try {
            writer.releaseLock();
          } catch {
            // ignore
          }
        });
    },
  };
}

async function handleVlessOverWS(
  request: Request,
  cfg: RuntimeConfig,
  clientIp: string,
  requestHostname: string
): Promise<Response> {
  const wsPair = new WebSocketPair();
  const client = wsPair[0];
  const webSocket = wsPair[1];
  webSocket.accept();

  const remoteSocketWrapper: { value: Socket | null } = { value: null };
  let isDns = false;
  let udpStreamWrite: ((chunk: ArrayBuffer) => void) | null = null;
  let udpStreamClose: (() => void) | null = null;
  const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';

  const cleanup = () => {
    if (remoteSocketWrapper.value) {
      safeCloseSocket(remoteSocketWrapper.value);
      remoteSocketWrapper.value = null;
    }
    if (udpStreamClose) {
      udpStreamClose();
      udpStreamClose = null;
    }
  };

  const readableStream = makeReadableWebSocketStream(webSocket, earlyDataHeader, cleanup);

  readableStream
    .pipeTo(
      new WritableStream<ArrayBuffer>({
        async write(chunk) {
          if (isDns && udpStreamWrite) {
            udpStreamWrite(chunk);
            return;
          }
          if (remoteSocketWrapper.value) {
            await writeToSocket(remoteSocketWrapper.value, new Uint8Array(chunk));
            return;
          }

          const parsed = parseVlessHeader(chunk, cfg.uuid);
          if (parsed.hasError) {
            if (parsed.reason === 'invalid_uuid') {
              recordUuidStrike(clientIp);
            }
            throw new Error(parsed.message);
          }

          clearUuidStrikes(clientIp);
          const vlessResponseHeader = new Uint8Array([parsed.vlessVersion[0], 0]);
          const rawClientData = chunk.slice(parsed.rawDataIndex);

          if (parsed.isUDP) {
            if (parsed.portRemote === 53) {
              isDns = true;
              const udp = await handleUDPOutBound(webSocket, vlessResponseHeader);
              udpStreamWrite = udp.write;
              udpStreamClose = udp.close;
              udpStreamWrite(rawClientData);
              return;
            }
            throw new Error('UDP relay is only permitted on DNS port 53');
          }

          await handleTCPOutBound(
            remoteSocketWrapper,
            parsed.addressType,
            parsed.addressRemote,
            parsed.portRemote,
            rawClientData,
            webSocket,
            vlessResponseHeader,
            cfg,
            requestHostname
          );
        },
        close() {
          cleanup();
        },
        abort() {
          cleanup();
        },
      })
    )
    .catch(() => {
      cleanup();
      safeCloseWebSocket(webSocket);
    });

  return new Response(null, { status: 101, webSocket: client });
}

async function serveCamouflage(request: Request, url: URL, cfg: RuntimeConfig): Promise<Response> {
  if (cfg.disguiseUrl) {
    try {
      const target = new URL(cfg.disguiseUrl);
      if (target.protocol !== 'https:') {
        throw new Error('Camouflage requires https://');
      }
      const targetPort = Number(target.port) || 443;
      const fw = checkDestinationFirewall(target.hostname, targetPort, {
        selfHosts: [url.hostname, cfg.host],
      });
      if (fw.blocked) {
        throw new Error('Camouflage target blocked');
      }
      target.pathname = url.pathname;
      target.search = url.search;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), CAMOUFLAGE_TIMEOUT_MS);
      try {
        const upstreamReq = new Request(target.toString(), {
          method: request.method === 'HEAD' ? 'HEAD' : 'GET',
          headers: {
            'User-Agent': request.headers.get('User-Agent') || 'Mozilla/5.0',
            Accept: request.headers.get('Accept') || '*/*',
          },
          redirect: 'manual',
          signal: controller.signal,
        });
        const resp = await fetch(upstreamReq);
        const cleanHeaders = new Headers(resp.headers);
        cleanHeaders.delete('set-cookie');
        cleanHeaders.set('cache-control', 'no-store');
        return new Response(resp.body, { status: resp.status, headers: cleanHeaders });
      } finally {
        clearTimeout(timer);
      }
    } catch {
      // Fallback to built-in minimal decoy page
    }
  }
  return new Response(renderDecoyHtml(url.hostname), {
    headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      const clientIp = getClientIp(request);
      const upgradeHeader = request.headers.get('Upgrade');
      const isWsUpgrade = Boolean(upgradeHeader && upgradeHeader.toLowerCase() === 'websocket');

      // Enforce per-IP invalid-UUID strike block & WS handshake rate limit BEFORE KV query or sockets
      if (isWsUpgrade) {
        const now = Date.now();
        if (isIpStrikeBlocked(clientIp, now)) {
          return new Response('Not Found', {
            status: 404,
            headers: { 'cache-control': 'no-store' },
          });
        }
        const rl = checkWsRateLimit(clientIp, now);
        if (rl.limited) {
          return new Response('Too Many Requests', {
            status: 429,
            headers: {
              'retry-after': String(rl.retryAfterSec),
              'cache-control': 'no-store',
            },
          });
        }
      }

      const cfg = await loadConfig(env, url.hostname);

      if (isWsUpgrade) {
        if (!cfg.tunnelEnabled) {
          return new Response('Forbidden', {
            status: 403,
            headers: { 'cache-control': 'no-store' },
          });
        }
        if (!checkOwnerPolicy(request, cfg, clientIp)) {
          return new Response('Forbidden', {
            status: 403,
            headers: { 'cache-control': 'no-store' },
          });
        }
        const expectedPath = cfg.wsPath.split('?')[0] || '/';
        if (cfg.strictWsPath && url.pathname !== expectedPath) {
          return new Response('Not Found', {
            status: 404,
            headers: { 'cache-control': 'no-store' },
          });
        }
        return await handleVlessOverWS(request, cfg, clientIp, url.hostname);
      }

      if (url.pathname === '/sub' || url.pathname.startsWith('/sub/')) {
        if (!cfg.subEnabled || !checkOwnerPolicy(request, cfg, clientIp)) {
          return new Response('Forbidden', {
            status: 403,
            headers: { 'cache-control': 'no-store' },
          });
        }
        let pathToken = '';
        if (url.pathname.startsWith('/sub/')) {
          try {
            pathToken = decodeURIComponent(url.pathname.slice(5));
          } catch {
            return new Response('Forbidden', {
              status: 403,
              headers: { 'cache-control': 'no-store' },
            });
          }
        }
        const token = url.searchParams.get('token') || pathToken;
        if (!verifySubToken(token, cfg)) {
          return new Response('Forbidden', {
            status: 403,
            headers: { 'cache-control': 'no-store' },
          });
        }
        return buildSubscriptionResponse(request, url, cfg);
      }

      if (url.pathname === cfg.adminPath || url.pathname === `${cfg.adminPath}/`) {
        return new Response(renderAdminHtml(url.hostname), {
          headers: {
            'content-type': 'text/html; charset=utf-8',
            'cache-control': 'no-store',
            'x-robots-tag': 'noindex, nofollow',
          },
        });
      }

      if (url.pathname === `${cfg.adminPath}/api`) {
        return await handleAdminApi(request, url, env, cfg, clientIp);
      }

      if (url.pathname === '/health') {
        if (!(await verifyHealthAuth(request, url, cfg))) {
          return await serveCamouflage(request, url, cfg);
        }
        return Response.json(
          {
            ok: true,
            service: 'cfcat',
            version: '1.0.0',
            host: cfg.host,
            kv_bound: cfg.kvBound,
            tunnel_enabled: cfg.tunnelEnabled,
            sub_enabled: cfg.subEnabled,
            strict_ws_path: cfg.strictWsPath,
            ech_enabled: cfg.ech.enabled,
            outbound_mode: cfg.outboundProxy
              ? 'chained-proxy'
              : cfg.proxyIP
                ? 'proxyip'
                : 'direct',
            endpoints_count: cfg.endpoints.length,
          },
          { headers: { 'cache-control': 'no-store' } }
        );
      }

      return await serveCamouflage(request, url, cfg);
    } catch {
      return new Response('Service Unavailable', {
        status: 503,
        headers: { 'cache-control': 'no-store' },
      });
    }
  },
};
