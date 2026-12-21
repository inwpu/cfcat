/**
 * Safe local Wrangler CLI bridge (local Node.js mode only).
 * Enables zero-token Cloudflare Workers deployment & Workers KV hot-updates
 * using the user's already-authenticated `wrangler` session.
 */
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { DEFAULT_ECH_CONFIG, DEFAULT_ENDPOINTS } from '../shared/endpoints.ts';
import {
  buildSubscriptionBundle,
  normalizeAdminPath,
  normalizeEchConfig,
  normalizeWsPath,
} from '../shared/subscription.ts';
import type { ActiveDeployment, EchConfig, EdgeMetaConfig, EndpointEntry } from '../shared/types.ts';
import { parseCountryListInput, parseIpAllowListInput, sanitizeProjectName } from './cloudflare.ts';
import { randomAlphaNum, randomHex } from './crypto.ts';
import { isCloudflareEdgeRuntime, sanitizeErrorMessage } from './security.ts';

const execFileAsync = promisify(execFile);
let deployInFlight = false;

function getProjectRoot(): string {
  if (typeof import.meta !== 'undefined' && import.meta.url) {
    return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
  }
  return typeof process !== 'undefined' && typeof process.cwd === 'function' ? process.cwd() : '.';
}

const KV_ID_RE = /^[a-f0-9]{32}$/i;

async function runWrangler(args: string[], timeoutMs = 45_000): Promise<{ stdout: string; stderr: string }> {
  if (isCloudflareEdgeRuntime()) {
    throw new Error('Wrangler CLI bridge is only available in local Node.js mode');
  }
  const { stdout, stderr } = await execFileAsync('wrangler', args, {
    cwd: getProjectRoot(),
    timeout: timeoutMs,
    maxBuffer: 4 * 1024 * 1024,
    env: { ...process.env, NO_COLOR: '1', CI: '1' },
  });
  return { stdout: stdout || '', stderr: stderr || '' };
}

export interface WranglerStatus {
  available: boolean;
  authenticated: boolean;
  accountName: string;
  accountId: string;
  kvNamespaces: Array<{ id: string; title: string }>;
  localConfigPresent: boolean;
  localWorkerName: string;
  localKvId: string;
  error?: string;
}

function readLocalEdgeConfig(): { name: string; kvId: string } | null {
  const cfgPath = path.join(getProjectRoot(), 'wrangler.edge.jsonc');
  if (!fs.existsSync(cfgPath)) return null;
  try {
    const raw = fs.readFileSync(cfgPath, 'utf8');
    const stripped = raw.replace(/^\s*\/\/.*$/gm, '');
    const parsed = JSON.parse(stripped) as {
      name?: string;
      kv_namespaces?: Array<{ binding?: string; id?: string }>;
    };
    const kv = (parsed.kv_namespaces || []).find((k) => k.binding === 'KV');
    return {
      name: parsed.name || 'cfcat',
      kvId: kv?.id && KV_ID_RE.test(kv.id) ? kv.id : '',
    };
  } catch {
    return null;
  }
}

let cachedWranglerStatus: { data: WranglerStatus; expiresAt: number } | null = null;

export async function getWranglerStatus(forceRefresh = false): Promise<WranglerStatus> {
  if (isCloudflareEdgeRuntime()) {
    return {
      available: false,
      authenticated: false,
      accountName: '',
      accountId: '',
      kvNamespaces: [],
      localConfigPresent: false,
      localWorkerName: 'cfcat',
      localKvId: '',
      error: 'Edge runtime does not expose local Wrangler CLI',
    };
  }

  if (!forceRefresh && cachedWranglerStatus && cachedWranglerStatus.expiresAt > Date.now()) {
    return cachedWranglerStatus.data;
  }

  const localCfg = readLocalEdgeConfig();
  try {
    const [whoamiRes, kvRes] = await Promise.all([
      runWrangler(['whoami'], 15_000),
      runWrangler(['kv', 'namespace', 'list'], 15_000).catch(() => ({ stdout: '', stderr: '' })),
    ]);
    const stdout = whoamiRes.stdout;
    const rowMatch = stdout.match(/│\s*([^│\n]+?)\s*│\s*([a-f0-9]{32})\s*│/i);
    const authenticated = Boolean(rowMatch) || stdout.includes('You are logged in');
    const accountName = rowMatch ? rowMatch[1].trim() : '';
    const accountId = rowMatch ? rowMatch[2].trim() : '';

    let kvNamespaces: Array<{ id: string; title: string }> = [];
    if (authenticated && kvRes.stdout) {
      try {
        const jsonStart = kvRes.stdout.indexOf('[');
        if (jsonStart >= 0) {
          const arr = JSON.parse(kvRes.stdout.slice(jsonStart)) as Array<{ id: string; title: string }>;
          kvNamespaces = arr.map((k) => ({ id: k.id, title: k.title }));
        }
      } catch {
        kvNamespaces = [];
      }
    }

    const result: WranglerStatus = {
      available: true,
      authenticated,
      accountName,
      accountId,
      kvNamespaces,
      localConfigPresent: Boolean(localCfg),
      localWorkerName: localCfg?.name || 'cfcat',
      localKvId: localCfg?.kvId || '',
    };
    cachedWranglerStatus = { data: result, expiresAt: Date.now() + 60_000 };
    return result;
  } catch (err) {
    return {
      available: false,
      authenticated: false,
      accountName: '',
      accountId: '',
      kvNamespaces: [],
      localConfigPresent: Boolean(localCfg),
      localWorkerName: localCfg?.name || 'cfcat',
      localKvId: localCfg?.kvId || '',
      error: sanitizeErrorMessage(err, 'wrangler unavailable'),
    };
  }
}

async function ensureWranglerKv(title: string): Promise<string> {
  const status = await getWranglerStatus();
  const existing = status.kvNamespaces.find((k) => k.title === title);
  if (existing && KV_ID_RE.test(existing.id)) return existing.id;

  const { stdout, stderr } = await runWrangler(['kv', 'namespace', 'create', title], 20_000);
  const combined = `${stdout}\n${stderr}`;
  const idMatch = combined.match(/"id"\s*:\s*"([a-f0-9]{32})"/i) || combined.match(/id\s*=\s*"([a-f0-9]{32})"/i);
  if (idMatch) return idMatch[1];

  // Re-list to pick up created namespace
  const refreshed = await getWranglerStatus();
  const created = refreshed.kvNamespaces.find((k) => k.title === title || k.title.endsWith(title));
  if (created) return created.id;
  throw new Error(`Failed to parse created KV namespace ID for ${title}`);
}

export async function wranglerKvGetMeta(kvId: string): Promise<Partial<EdgeMetaConfig> | null> {
  if (!KV_ID_RE.test(kvId)) throw new Error('Invalid KV namespace ID');
  try {
    const { stdout } = await runWrangler(['kv', 'key', 'get', '--remote', '--namespace-id', kvId, 'meta'], 15_000);
    const trimmed = stdout.trim();
    if (!trimmed) return null;
    return JSON.parse(trimmed) as Partial<EdgeMetaConfig>;
  } catch {
    return null;
  }
}

export async function wranglerKvPutMeta(kvId: string, meta: EdgeMetaConfig): Promise<void> {
  if (!KV_ID_RE.test(kvId)) throw new Error('Invalid KV namespace ID');
  await runWrangler(
    ['kv', 'key', 'put', '--remote', '--namespace-id', kvId, 'meta', JSON.stringify(meta)],
    20_000
  );
}

export async function deployWorkerViaWrangler(params: {
  workerName?: string;
  uuid?: string;
  adminPassword?: string;
  adminPath?: string;
  subToken?: string;
  subEnabled?: boolean;
  tunnelEnabled?: boolean;
  allowedCountries?: string[] | string;
  allowedIps?: string[] | string;
  wsPath?: string;
  strictWsPath?: boolean;
  proxyIp?: string;
  outboundProxy?: string;
  disguiseUrl?: string;
  nodePrefix?: string;
  ech?: Partial<EchConfig>;
  studioOrigin?: string;
}): Promise<ActiveDeployment> {
  if (deployInFlight) {
    throw new Error('Another Wrangler deployment is already in progress. Please wait until it finishes.');
  }
  deployInFlight = true;
  try {
    const status = await getWranglerStatus();
    if (!status.authenticated) {
      throw new Error('Wrangler is not authenticated. Run `wrangler login` in terminal first.');
    }

    const workerName = sanitizeProjectName(params.workerName || 'cfcat', 'cfcat');
    const kvTitle = `${workerName}-kv`;
    const kvId = await ensureWranglerKv(kvTitle);

    const existing = (await wranglerKvGetMeta(kvId)) || {};
    const finalUuid = params.uuid?.trim() || existing.uuid || crypto.randomUUID();
    const finalPwd = params.adminPassword?.trim() || existing.admin_password || randomAlphaNum(14);
    const finalWsPath = normalizeWsPath(
      params.wsPath?.trim() || existing.ws_path || `/ws-${randomHex(4)}`
    );
    const strictWsPath =
      params.strictWsPath !== undefined
        ? params.strictWsPath
        : existing.strict_ws_path !== undefined
          ? Boolean(existing.strict_ws_path)
          : true;
    const finalAdminPath = normalizeAdminPath(
      params.adminPath?.trim() || existing.admin_path || `/ctl-${randomHex(4)}`
    );
    const finalSubToken =
      params.subToken?.trim() || existing.sub_token || randomAlphaNum(24);
    const finalTunnelEnabled =
      params.tunnelEnabled !== undefined
        ? params.tunnelEnabled
        : existing.tunnel_enabled !== undefined
          ? Boolean(existing.tunnel_enabled)
          : true;
    const finalSubEnabled =
      params.subEnabled !== undefined
        ? params.subEnabled
        : existing.sub_enabled !== undefined
          ? Boolean(existing.sub_enabled)
          : true;
    const finalAllowedCountries =
      params.allowedCountries !== undefined
        ? parseCountryListInput(params.allowedCountries)
        : parseCountryListInput(existing.owner_policy?.allowed_countries ?? existing.allowed_countries);
    const finalAllowedIps =
      params.allowedIps !== undefined
        ? parseIpAllowListInput(params.allowedIps)
        : parseIpAllowListInput(existing.owner_policy?.allowed_ips ?? existing.allowed_ips);
    const finalProxyIp = params.proxyIp !== undefined ? params.proxyIp.trim() : existing.proxy_ip || '';
    const finalOutbound =
      params.outboundProxy !== undefined ? params.outboundProxy.trim() : existing.outbound_proxy || '';
    const finalDisguise =
      params.disguiseUrl !== undefined ? params.disguiseUrl.trim() : existing.disguise_url || '';
    const finalPrefix = (params.nodePrefix || existing.node_prefix || 'CFcat').trim().slice(0, 32) || 'CFcat';
    const finalEch = normalizeEchConfig({ ...DEFAULT_ECH_CONFIG, ...existing.ech, ...params.ech });

    const ownerPolicy = {
      ...existing.owner_policy,
      allowed_countries: finalAllowedCountries,
      allowed_ips: finalAllowedIps,
    };

    const metaDoc: EdgeMetaConfig = {
      ...existing,
      project_name: workerName,
      deploy_target: 'worker',
      uuid: finalUuid,
      admin_password: finalPwd,
      admin_path: finalAdminPath,
      sub_token: finalSubToken,
      sub_enabled: finalSubEnabled,
      tunnel_enabled: finalTunnelEnabled,
      ws_path: finalWsPath,
      strict_ws_path: strictWsPath,
      proxy_ip: finalProxyIp,
      outbound_proxy: finalOutbound,
      disguise_url: finalDisguise,
      node_prefix: finalPrefix,
      custom_domain: existing.custom_domain || '',
      owner_policy: ownerPolicy,
      allowed_countries: finalAllowedCountries,
      allowed_ips: finalAllowedIps,
      ech: finalEch,
      endpoints: existing.endpoints?.length ? existing.endpoints : DEFAULT_ENDPOINTS,
      created_at: existing.created_at || new Date().toISOString(),
      updated_at: new Date().toISOString(),
    };

    await wranglerKvPutMeta(kvId, metaDoc);

    // Ensure compiled edge worker bundle exists
    const edgeBundlePath = path.join(getProjectRoot(), 'dist', 'edge', '_worker.js');
    if (!fs.existsSync(edgeBundlePath)) {
      throw new Error('dist/edge/_worker.js is missing. Run `npm run build:edge` first.');
    }

    // Write local wrangler.edge.jsonc
    const edgeConfig = {
      $schema: 'https://raw.githubusercontent.com/cloudflare/workers-sdk/main/packages/wrangler/config-schema.json',
      name: workerName,
      main: 'dist/edge/_worker.js',
      compatibility_date: '2025-11-04',
      workers_dev: true,
      kv_namespaces: [{ binding: 'KV', id: kvId }],
    };
    const cfgPath = path.join(getProjectRoot(), 'wrangler.edge.jsonc');
    fs.writeFileSync(cfgPath, JSON.stringify(edgeConfig, null, 2) + '\n', 'utf8');

    const { stdout, stderr } = await runWrangler(['deploy', '-c', cfgPath], 60_000);
    const combined = `${stdout}\n${stderr}`;
    const urlMatch = combined.match(/https:\/\/([a-z0-9.-]+\.workers\.dev)/i);
    const defaultHost = urlMatch ? urlMatch[1].toLowerCase() : `${workerName}.workers.dev`;
    const activeHost = metaDoc.custom_domain || defaultHost;

    const subscription = buildSubscriptionBundle({
      host: activeHost,
      uuid: finalUuid,
      subToken: finalSubToken,
      adminPath: finalAdminPath,
      wsPath: finalWsPath,
      nodePrefix: finalPrefix,
      endpoints: metaDoc.endpoints,
      ech: finalEch,
      studioOrigin: params.studioOrigin,
    });

    return {
      mode: 'wrangler',
      accountId: status.accountId,
      accountName: status.accountName || 'Wrangler Local',
      projectName: workerName,
      kvNamespaceId: kvId,
      kvTitle,
      defaultHost,
      activeHost,
      uuid: finalUuid,
      adminPassword: finalPwd,
      adminPath: finalAdminPath,
      subToken: finalSubToken,
      subEnabled: finalSubEnabled,
      tunnelEnabled: finalTunnelEnabled,
      allowedCountries: finalAllowedCountries,
      allowedIps: finalAllowedIps,
      ownerPolicy,
      wsPath: finalWsPath,
      strictWsPath,
      proxyIp: finalProxyIp,
      outboundProxy: finalOutbound,
      disguiseUrl: finalDisguise,
      nodePrefix: finalPrefix,
      ech: finalEch,
      domainBinding: null,
      subscription,
      steps: [
        { step: 'Wrangler OAuth session', status: 'done', detail: `Account ${status.accountName || status.accountId}` },
        { step: 'Workers KV synced', status: 'done', detail: `${kvTitle} (${kvId.slice(0, 8)}...)` },
        { step: 'Deployed Worker', status: 'done', detail: `Live at https://${defaultHost}` },
      ],
    };
  } finally {
    deployInFlight = false;
  }
}

export async function hotUpdateViaWrangler(params: {
  kvNamespaceId: string;
  host: string;
  proxyIp?: string;
  outboundProxy?: string;
  wsPath?: string;
  strictWsPath?: boolean;
  disguiseUrl?: string;
  nodePrefix?: string;
  tunnelEnabled?: boolean;
  subEnabled?: boolean;
  subToken?: string;
  adminPath?: string;
  allowedCountries?: string[] | string;
  allowedIps?: string[] | string;
  ech?: Partial<EchConfig>;
  endpoints?: EndpointEntry[];
  studioOrigin?: string;
}) {
  const existing = (await wranglerKvGetMeta(params.kvNamespaceId)) || {};
  const nextWsPath =
    params.wsPath !== undefined ? normalizeWsPath(params.wsPath) : existing.ws_path || '/';
  const nextAdminPath =
    params.adminPath !== undefined
      ? normalizeAdminPath(params.adminPath)
      : normalizeAdminPath(existing.admin_path);
  const nextSubToken =
    params.subToken !== undefined ? params.subToken.trim() : existing.sub_token || '';
  const nextTunnelEnabled =
    params.tunnelEnabled !== undefined
      ? params.tunnelEnabled
      : existing.tunnel_enabled !== undefined
        ? Boolean(existing.tunnel_enabled)
        : true;
  const nextSubEnabled =
    params.subEnabled !== undefined
      ? params.subEnabled
      : existing.sub_enabled !== undefined
        ? Boolean(existing.sub_enabled)
        : true;
  const nextAllowedCountries =
    params.allowedCountries !== undefined
      ? parseCountryListInput(params.allowedCountries)
      : parseCountryListInput(existing.owner_policy?.allowed_countries ?? existing.allowed_countries);
  const nextAllowedIps =
    params.allowedIps !== undefined
      ? parseIpAllowListInput(params.allowedIps)
      : parseIpAllowListInput(existing.owner_policy?.allowed_ips ?? existing.allowed_ips);

  const nextMeta: EdgeMetaConfig = {
    ...existing,
    project_name: existing.project_name || 'cfcat',
    deploy_target: 'worker',
    uuid: existing.uuid || crypto.randomUUID(),
    admin_password: existing.admin_password,
    admin_path: nextAdminPath,
    sub_token: nextSubToken,
    sub_enabled: nextSubEnabled,
    tunnel_enabled: nextTunnelEnabled,
    ws_path: nextWsPath,
    strict_ws_path:
      params.strictWsPath !== undefined
        ? params.strictWsPath
        : existing.strict_ws_path !== undefined
          ? Boolean(existing.strict_ws_path)
          : nextWsPath.split('?')[0] !== '/',
    proxy_ip: params.proxyIp !== undefined ? params.proxyIp.trim() : existing.proxy_ip || '',
    outbound_proxy:
      params.outboundProxy !== undefined ? params.outboundProxy.trim() : existing.outbound_proxy || '',
    disguise_url:
      params.disguiseUrl !== undefined ? params.disguiseUrl.trim() : existing.disguise_url || '',
    node_prefix:
      params.nodePrefix !== undefined && params.nodePrefix.trim()
        ? params.nodePrefix.trim().slice(0, 32)
        : existing.node_prefix || 'CFcat',
    custom_domain: existing.custom_domain || '',
    owner_policy: {
      ...existing.owner_policy,
      allowed_countries: nextAllowedCountries,
      allowed_ips: nextAllowedIps,
    },
    allowed_countries: nextAllowedCountries,
    allowed_ips: nextAllowedIps,
    ech: normalizeEchConfig({ ...existing.ech, ...params.ech }),
    endpoints:
      params.endpoints && params.endpoints.length > 0
        ? params.endpoints
        : existing.endpoints || DEFAULT_ENDPOINTS,
    created_at: existing.created_at,
    updated_at: new Date().toISOString(),
  };

  await wranglerKvPutMeta(params.kvNamespaceId, nextMeta);

  const subscription = buildSubscriptionBundle({
    host: params.host,
    uuid: nextMeta.uuid,
    subToken: nextMeta.sub_token || undefined,
    adminPath: nextMeta.admin_path,
    wsPath: nextMeta.ws_path,
    nodePrefix: nextMeta.node_prefix,
    endpoints: nextMeta.endpoints,
    ech: nextMeta.ech,
    studioOrigin: params.studioOrigin,
  });

  return { kvNamespaceId: params.kvNamespaceId, meta: nextMeta, subscription };
}
