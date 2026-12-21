/**
 * Stateless Cloudflare REST API v4 orchestrator.
 * Supports BOTH Cloudflare Workers Scripts API and Cloudflare Pages Direct Upload API (BLAKE3),
 * Workers KV zero-redeploy hot updates, and full custom domain / Zone / NS / SSL / ECH lifecycle.
 */
import { DEFAULT_ECH_CONFIG, DEFAULT_ENDPOINTS } from '../shared/endpoints.ts';
import {
  buildSubscriptionBundle,
  normalizeAdminPath,
  normalizeEchConfig,
  normalizeHost,
  normalizeUuid,
  normalizeWsPath,
} from '../shared/subscription.ts';
import type {
  ActiveDeployment,
  DeployStepLog,
  DomainBindingResult,
  DomainHealthReport,
  EchConfig,
  EdgeMetaConfig,
  EndpointEntry,
} from '../shared/types.ts';
import { computePagesAssetHash, jsEscape, randomAlphaNum, randomHex } from './crypto.ts';
import { isCloudflareEdgeRuntime, isGlobalApiKey } from './security.ts';
import { probeTlsHttpRtt } from './tester.ts';

export function parseCountryListInput(raw: unknown): string[] {
  const items = Array.isArray(raw)
    ? raw.map((x) => String(x || ''))
    : typeof raw === 'string'
      ? raw.split(/[\s,;\n]+/)
      : [];
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    const code = item.trim().toUpperCase();
    if (/^[A-Z]{2}$/.test(code) && !seen.has(code)) {
      seen.add(code);
      out.push(code);
    }
  }
  return out;
}

export function parseIpAllowListInput(raw: unknown): string[] {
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

let cachedEdgeSource: string | null = null;

async function loadCompiledEdgeWorker(): Promise<string> {
  if (cachedEdgeSource) return cachedEdgeSource;
  if (!isCloudflareEdgeRuntime()) {
    const [fsMod, pathMod] = (await Promise.all([
      import(/* @vite-ignore */ 'node:fs'),
      import(/* @vite-ignore */ 'node:path'),
    ])) as [typeof import('node:fs'), typeof import('node:path')];
    const candidates = [
      pathMod.resolve(process.cwd(), 'dist', 'edge', '_worker.js'),
      pathMod.resolve(process.cwd(), '..', 'dist', 'edge', '_worker.js'),
    ];
    for (const p of candidates) {
      if (fsMod.existsSync(p)) {
        cachedEdgeSource = fsMod.readFileSync(p, 'utf8');
        return cachedEdgeSource;
      }
    }
    throw new CloudflareApiError(
      'Compiled edge runtime dist/edge/_worker.js not found. Run `npm run build:edge` locally first.',
      500
    );
  }
  throw new CloudflareApiError(
    'Cloud-hosted Studio intentionally omits embedded edge payload. Run CFcat locally (`npm start`) to deploy from your compiled dist/edge/_worker.js.',
    400
  );
}

const CF_API_BASE = 'https://api.cloudflare.com/client/v4';
const PROJECT_NAME_RE = /^[a-z0-9][a-z0-9-]{1,56}[a-z0-9]$/;
const FREE_SLD_SUFFIXES = new Set([
  'ccwu.cc', 'cc.cd', 'us.ci', 'de5.net', 'us.kg', 'dpdns.org', 'eu.org', 'qzz.io', 'xx.kg',
]);

export interface CfApiErrorDetail {
  code?: number;
  message: string;
}

export class CloudflareApiError extends Error {
  status: number;
  code?: number;
  errors: CfApiErrorDetail[];

  constructor(message: string, status = 400, errors: CfApiErrorDetail[] = [], code?: number) {
    super(message);
    this.name = 'CloudflareApiError';
    this.status = status;
    this.code = code;
    this.errors = errors;
  }
}

export function assertValidApiToken(rawToken: string): string {
  const token = String(rawToken || '').trim();
  if (!token || token.length < 20 || /[\s\r\n\x00-\x1f]/.test(token)) {
    throw new CloudflareApiError('Invalid Cloudflare API Token format (check for whitespace or truncation).', 400);
  }
  if (isGlobalApiKey(token)) {
    throw new CloudflareApiError(
      'Global API Key rejected for safety. Create a least-privilege scoped API Token instead.',
      400
    );
  }
  return token;
}

interface CfEnvelope<T> {
  success: boolean;
  errors?: CfApiErrorDetail[];
  result: T;
}

async function cfRequest<T>(
  token: string,
  path: string,
  init: RequestInit & { expectRawText?: boolean } = {}
): Promise<T> {
  const { expectRawText, ...fetchInit } = init;
  const headers = new Headers(fetchInit.headers);
  headers.set('Authorization', `Bearer ${token.trim()}`);
  headers.set('User-Agent', 'cfcat/1.0');
  if (fetchInit.body && typeof fetchInit.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const resp = await fetch(`${CF_API_BASE}${path}`, { ...fetchInit, headers });
  const rawText = await resp.text();

  if (expectRawText) {
    if (!resp.ok) {
      let parsedErr: CfEnvelope<unknown> | null = null;
      try {
        parsedErr = JSON.parse(rawText) as CfEnvelope<unknown>;
      } catch {
        parsedErr = null;
      }
      const first = parsedErr?.errors?.[0];
      throw new CloudflareApiError(
        first?.message || `Cloudflare API HTTP ${resp.status}`,
        resp.status,
        parsedErr?.errors || [],
        first?.code
      );
    }
    return rawText as unknown as T;
  }

  let parsed: CfEnvelope<T> | null = null;
  try {
    parsed = JSON.parse(rawText) as CfEnvelope<T>;
  } catch {
    throw new CloudflareApiError(`Unexpected non-JSON response from Cloudflare (HTTP ${resp.status})`, resp.status);
  }

  if (!resp.ok || !parsed.success) {
    const first = parsed.errors?.[0];
    const msg = first?.message || `Cloudflare API error (HTTP ${resp.status})`;
    throw new CloudflareApiError(msg, resp.status, parsed.errors || [], first?.code);
  }
  return parsed.result;
}

export function sanitizeProjectName(raw?: string, fallbackPrefix = 'cfcat'): string {
  if (!raw || !raw.trim()) return `${fallbackPrefix}-${randomAlphaNum(6, true)}`;
  const name = raw.trim().toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/^-+|-+$/g, '');
  if (!PROJECT_NAME_RE.test(name)) {
    throw new CloudflareApiError(
      'Name must be 3-58 chars of lowercase letters, digits, and hyphens (no leading/trailing hyphen).',
      400
    );
  }
  return name;
}

export async function renderEdgeWorkerScript(params: {
  uuid: string;
  proxyIp?: string;
  outboundProxy?: string;
  wsPath?: string;
  adminPassword?: string;
  adminPath?: string;
  subToken?: string;
  nodePrefix?: string;
  disguiseUrl?: string;
}): Promise<string> {
  const tpl = await loadCompiledEdgeWorker();
  return tpl
    .replaceAll('__CFCAT_UUID__', jsEscape(params.uuid))
    .replaceAll('__CFCAT_PROXYIP__', jsEscape(params.proxyIp || ''))
    .replaceAll('__CFCAT_OUTBOUND_PROXY__', jsEscape(params.outboundProxy || ''))
    .replaceAll('__CFCAT_WS_PATH__', jsEscape(params.wsPath || '/'))
    .replaceAll('__CFCAT_ADMIN_PASSWORD__', jsEscape(params.adminPassword || ''))
    .replaceAll('__CFCAT_ADMIN_PATH__', jsEscape(params.adminPath || '/admin'))
    .replaceAll('__CFCAT_SUB_TOKEN__', jsEscape(params.subToken || ''))
    .replaceAll('__CFCAT_NODE_PREFIX__', jsEscape(params.nodePrefix || 'CFcat'))
    .replaceAll('__CFCAT_DISGUISE_URL__', jsEscape(params.disguiseUrl || ''));
}

export interface ExistingProjectItem {
  target: 'worker' | 'pages';
  name: string;
  host: string;
  domains: string[];
  createdOn?: string;
}

export interface TokenInspection {
  tokenStatus: string;
  accounts: Array<{ id: string; name: string }>;
  defaultAccountId: string;
  canManageZones: boolean;
  zones: Array<{ id: string; name: string; status: string }>;
  canManagePages: boolean;
  canManageWorkers: boolean;
  workersSubdomain: string;
  existingProjects: ExistingProjectItem[];
}

export async function inspectCloudflareToken(rawToken: string): Promise<TokenInspection> {
  const token = assertValidApiToken(rawToken);
  const verify = await cfRequest<{ id: string; status: string }>(token, '/user/tokens/verify');
  if (verify.status !== 'active') {
    throw new CloudflareApiError(`API Token status is "${verify.status}" (expected active).`, 401);
  }

  const accounts = await cfRequest<Array<{ id: string; name: string }>>(token, '/accounts?per_page=30');
  if (!accounts?.length) {
    throw new CloudflareApiError(
      'No accounts visible to this token. Ensure Account Settings: Read permission is granted.',
      403
    );
  }

  const primaryAccountId = accounts[0].id;
  let canManageZones = false;
  let zones: Array<{ id: string; name: string; status: string }> = [];
  try {
    const zList = await cfRequest<Array<{ id: string; name: string; status: string }>>(token, '/zones?per_page=50');
    canManageZones = true;
    zones = (zList || []).map((z) => ({ id: z.id, name: z.name, status: z.status || '' }));
  } catch {
    canManageZones = false;
  }

  const existingProjects: ExistingProjectItem[] = [];
  let canManagePages = false;
  try {
    const pages = await cfRequest<
      Array<{ name: string; subdomain?: string; domains?: string[]; created_on?: string }>
    >(token, `/accounts/${primaryAccountId}/pages/projects`);
    canManagePages = true;
    for (const p of pages || []) {
      existingProjects.push({
        target: 'pages',
        name: p.name,
        host: p.subdomain || `${p.name}.pages.dev`,
        domains: (p.domains || []).filter((d) => !d.endsWith('.pages.dev')),
        createdOn: p.created_on,
      });
    }
  } catch {
    canManagePages = false;
  }

  let canManageWorkers = false;
  let workersSubdomain = '';
  try {
    const subRes = await cfRequest<{ subdomain?: string }>(
      token,
      `/accounts/${primaryAccountId}/workers/subdomain`
    ).catch(() => ({ subdomain: '' }));
    workersSubdomain = subRes?.subdomain || '';

    const scripts = await cfRequest<Array<{ id: string; created_on?: string }>>(
      token,
      `/accounts/${primaryAccountId}/workers/scripts`
    );
    canManageWorkers = true;
    for (const s of scripts || []) {
      existingProjects.push({
        target: 'worker',
        name: s.id,
        host: workersSubdomain ? `${s.id}.${workersSubdomain}.workers.dev` : `${s.id}.workers.dev`,
        domains: [],
        createdOn: s.created_on,
      });
    }
  } catch {
    canManageWorkers = false;
  }

  if (!canManagePages && !canManageWorkers) {
    throw new CloudflareApiError(
      'Token lacks both Cloudflare Pages:Edit and Workers Scripts:Edit permissions.',
      403
    );
  }

  return {
    tokenStatus: verify.status,
    accounts: accounts.map((a) => ({ id: a.id, name: a.name || a.id })),
    defaultAccountId: primaryAccountId,
    canManageZones,
    zones,
    canManagePages,
    canManageWorkers,
    workersSubdomain,
    existingProjects,
  };
}

export async function ensureKvNamespace(
  token: string,
  accountId: string,
  title: string
): Promise<{ id: string; title: string; reused: boolean }> {
  try {
    const created = await cfRequest<{ id: string; title: string }>(
      token,
      `/accounts/${accountId}/storage/kv/namespaces`,
      { method: 'POST', body: JSON.stringify({ title }) }
    );
    return { id: created.id, title: created.title || title, reused: false };
  } catch (err) {
    if (err instanceof CloudflareApiError && (err.status === 401 || err.status === 403)) {
      throw new CloudflareApiError('Token lacks Workers KV Storage: Edit permission.', 403);
    }
    const list = await cfRequest<Array<{ id: string; title: string }>>(
      token,
      `/accounts/${accountId}/storage/kv/namespaces?per_page=100`
    );
    const matched = list.find((ns) => ns.title === title);
    if (matched) return { id: matched.id, title: matched.title, reused: true };
    throw err;
  }
}

export async function kvPutMeta(
  token: string,
  accountId: string,
  kvId: string,
  meta: EdgeMetaConfig
): Promise<void> {
  await cfRequest<unknown>(
    token,
    `/accounts/${accountId}/storage/kv/namespaces/${kvId}/values/meta`,
    {
      method: 'PUT',
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      body: JSON.stringify(meta),
    }
  );
}

export async function kvGetMeta(
  token: string,
  accountId: string,
  kvId: string
): Promise<Partial<EdgeMetaConfig> | null> {
  try {
    const text = await cfRequest<string>(
      token,
      `/accounts/${accountId}/storage/kv/namespaces/${kvId}/values/meta`,
      { expectRawText: true }
    );
    const parsed = JSON.parse(text) as Partial<EdgeMetaConfig>;
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

export async function deployViaApi(params: {
  token: string;
  accountId?: string;
  target: 'worker' | 'pages';
  projectName?: string;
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
  customDomain?: string;
  zoneRoot?: string;
  studioOrigin?: string;
}): Promise<ActiveDeployment> {
  const token = assertValidApiToken(params.token);
  const inspected = await inspectCloudflareToken(token);
  const account = inspected.accounts.find((a) => a.id === params.accountId) || inspected.accounts[0];
  const steps: DeployStepLog[] = [
    { step: 'Verify token', status: 'done', detail: `Authenticated account ${account.name}` },
  ];

  const projName = sanitizeProjectName(params.projectName, 'cfcat');
  const finalUuid = params.uuid?.trim() ? normalizeUuid(params.uuid) : crypto.randomUUID();
  const finalPwd = params.adminPassword?.trim() || randomAlphaNum(14);
  const finalWsPath = normalizeWsPath(params.wsPath?.trim() || `/ws-${randomHex(4)}`);
  const strictWsPath = params.strictWsPath !== undefined ? params.strictWsPath : true;
  const finalAdminPath = normalizeAdminPath(params.adminPath?.trim() || `/ctl-${randomHex(4)}`);
  const finalSubToken = params.subToken?.trim() || randomAlphaNum(24);
  const finalTunnelEnabled = params.tunnelEnabled !== undefined ? params.tunnelEnabled : true;
  const finalSubEnabled = params.subEnabled !== undefined ? params.subEnabled : true;
  const finalAllowedCountries = parseCountryListInput(params.allowedCountries);
  const finalAllowedIps = parseIpAllowListInput(params.allowedIps);
  const finalProxyIp = (params.proxyIp || '').trim();
  const finalOutbound = (params.outboundProxy || '').trim();
  const finalDisguise = (params.disguiseUrl || '').trim();
  const finalPrefix = (params.nodePrefix || 'CFcat').trim().slice(0, 32) || 'CFcat';
  const finalEch = normalizeEchConfig(params.ech || DEFAULT_ECH_CONFIG);

  // 1. KV Namespace + initial meta
  const kvInfo = await ensureKvNamespace(token, account.id, `${projName}-kv`);
  const ownerPolicy = {
    allowed_countries: finalAllowedCountries,
    allowed_ips: finalAllowedIps,
  };
  const metaDoc: EdgeMetaConfig = {
    project_name: projName,
    deploy_target: params.target,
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
    custom_domain: '',
    owner_policy: ownerPolicy,
    allowed_countries: finalAllowedCountries,
    allowed_ips: finalAllowedIps,
    ech: finalEch,
    endpoints: DEFAULT_ENDPOINTS,
    created_at: new Date().toISOString(),
  };
  await kvPutMeta(token, account.id, kvInfo.id, metaDoc);
  steps.push({
    step: 'Provision Workers KV',
    status: 'done',
    detail: kvInfo.reused ? `Reused KV "${kvInfo.title}"` : `Created KV "${kvInfo.title}"`,
  });

  const workerSource = await renderEdgeWorkerScript({
    uuid: finalUuid,
    proxyIp: finalProxyIp,
    outboundProxy: finalOutbound,
    wsPath: finalWsPath,
    adminPassword: finalPwd,
    adminPath: finalAdminPath,
    subToken: finalSubToken,
    nodePrefix: finalPrefix,
    disguiseUrl: finalDisguise,
  });

  let defaultHost = '';
  let domainBinding: DomainBindingResult | null = null;
  let activeHost = '';

  if (params.target === 'worker') {
    // Deploy directly via Cloudflare Workers Scripts API (ESM + KV binding + secret_text bindings)
    const metadata = {
      main_module: '_worker.js',
      compatibility_date: '2025-11-04',
      bindings: [
        { type: 'kv_namespace', name: 'KV', namespace_id: kvInfo.id },
        { type: 'plain_text', name: 'UUID', text: finalUuid },
        { type: 'secret_text', name: 'ADMIN_PASSWORD', text: finalPwd },
        { type: 'plain_text', name: 'ADMIN_PATH', text: finalAdminPath },
        { type: 'secret_text', name: 'SUB_TOKEN', text: finalSubToken },
        { type: 'plain_text', name: 'WS_PATH', text: finalWsPath },
        { type: 'plain_text', name: 'STRICT_WS_PATH', text: strictWsPath ? '1' : '0' },
        ...(finalOutbound ? [{ type: 'secret_text', name: 'OUTBOUND_PROXY', text: finalOutbound }] : []),
      ],
    };

    const form = new FormData();
    form.set('metadata', JSON.stringify(metadata));
    form.set(
      '_worker.js',
      new Blob([workerSource], { type: 'application/javascript+module' }),
      '_worker.js'
    );

    await cfRequest<unknown>(
      token,
      `/accounts/${account.id}/workers/scripts/${encodeURIComponent(projName)}`,
      { method: 'PUT', body: form }
    );

    // Enable workers.dev subdomain
    await cfRequest<unknown>(
      token,
      `/accounts/${account.id}/workers/scripts/${encodeURIComponent(projName)}/subdomain`,
      { method: 'POST', body: JSON.stringify({ enabled: true }) }
    ).catch(() => null);

    let sub = inspected.workersSubdomain;
    if (!sub) {
      const subRes = await cfRequest<{ subdomain?: string }>(
        token,
        `/accounts/${account.id}/workers/subdomain`
      ).catch(() => ({ subdomain: '' }));
      sub = subRes?.subdomain || '';
    }
    defaultHost = sub ? `${projName}.${sub}.workers.dev` : `${projName}.workers.dev`;
    activeHost = defaultHost;
    steps.push({
      step: 'Upload Cloudflare Worker',
      status: 'done',
      detail: `Deployed ESM Worker to ${defaultHost}`,
    });
  } else {
    // Cloudflare Pages Direct Upload API with official Wrangler BLAKE3 asset hash
    const prodConfig = {
      compatibility_date: '2025-11-04',
      env_vars: {
        UUID: { type: 'plain_text', value: finalUuid },
        ADMIN_PASSWORD: { type: 'secret_text', value: finalPwd },
        ADMIN_PATH: { type: 'plain_text', value: finalAdminPath },
        SUB_TOKEN: { type: 'secret_text', value: finalSubToken },
        WS_PATH: { type: 'plain_text', value: finalWsPath },
        STRICT_WS_PATH: { type: 'plain_text', value: strictWsPath ? '1' : '0' },
        ...(finalOutbound ? { OUTBOUND_PROXY: { type: 'secret_text', value: finalOutbound } } : {}),
      },
      kv_namespaces: {
        KV: { namespace_id: kvInfo.id },
      },
    };

    defaultHost = `${projName}.pages.dev`;
    try {
      const created = await cfRequest<{ subdomain?: string }>(
        token,
        `/accounts/${account.id}/pages/projects`,
        {
          method: 'POST',
          body: JSON.stringify({
            name: projName,
            production_branch: 'main',
            deployment_configs: { production: prodConfig, preview: prodConfig },
          }),
        }
      );
      if (created?.subdomain) defaultHost = created.subdomain;
    } catch (err) {
      if (err instanceof CloudflareApiError && err.code === 8000007) {
        const patched = await cfRequest<{ subdomain?: string }>(
          token,
          `/accounts/${account.id}/pages/projects/${encodeURIComponent(projName)}`,
          {
            method: 'PATCH',
            body: JSON.stringify({ deployment_configs: { production: prodConfig, preview: prodConfig } }),
          }
        );
        if (patched?.subdomain) defaultHost = patched.subdomain;
      } else {
        throw err;
      }
    }

    const tokRes = await cfRequest<{ jwt: string }>(
      token,
      `/accounts/${account.id}/pages/projects/${encodeURIComponent(projName)}/upload-token`
    );
    const { base64Value, hashHex } = computePagesAssetHash('User-agent: *\nDisallow: /\n', 'txt');

    await cfRequest<unknown>(tokRes.jwt, '/pages/assets/upload', {
      method: 'POST',
      body: JSON.stringify([
        {
          key: hashHex,
          value: base64Value,
          metadata: { contentType: 'text/plain; charset=utf-8' },
          base64: true,
        },
      ]),
    });
    await cfRequest<unknown>(tokRes.jwt, '/pages/assets/upsert-hashes', {
      method: 'POST',
      body: JSON.stringify({ hashes: [hashHex] }),
    });

    const form = new FormData();
    form.set('manifest', JSON.stringify({ '/robots.txt': hashHex }));
    form.set('branch', 'main');
    form.set(
      '_worker.js',
      new Blob([workerSource], { type: 'application/javascript+module' }),
      '_worker.js'
    );
    await cfRequest<unknown>(
      token,
      `/accounts/${account.id}/pages/projects/${encodeURIComponent(projName)}/deployments`,
      { method: 'POST', body: form }
    );

    activeHost = defaultHost;
    steps.push({
      step: 'Upload Cloudflare Pages',
      status: 'done',
      detail: `Deployed _worker.js via BLAKE3 Direct Upload to ${defaultHost}`,
    });

    if (params.customDomain?.trim()) {
      try {
        domainBinding = await bindCustomDomainToPages({
          token,
          accountId: account.id,
          projectName: projName,
          pagesDevDomain: defaultHost,
          rawHostname: params.customDomain.trim(),
          explicitZoneRoot: params.zoneRoot,
          kvNamespaceId: kvInfo.id,
        });
        if (domainBinding.bound) {
          activeHost = domainBinding.hostname;
          steps.push({ step: 'Bind custom domain', status: 'done', detail: domainBinding.message });
        } else {
          steps.push({ step: 'Custom domain pending NS', status: 'warn', detail: domainBinding.message });
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Domain bind failed';
        domainBinding = {
          bound: false,
          status: 'error',
          hostname: params.customDomain.trim(),
          zoneName: params.zoneRoot || params.customDomain.trim(),
          zoneId: '',
          cnameTarget: defaultHost,
          message: msg,
        };
        steps.push({ step: 'Bind custom domain', status: 'warn', detail: msg });
      }
    }
  }

  const subscription = buildSubscriptionBundle({
    host: activeHost,
    uuid: finalUuid,
    subToken: finalSubToken,
    adminPath: finalAdminPath,
    wsPath: finalWsPath,
    nodePrefix: finalPrefix,
    endpoints: DEFAULT_ENDPOINTS,
    ech: finalEch,
    studioOrigin: params.studioOrigin,
  });

  return {
    mode: params.target === 'worker' ? 'api-worker' : 'api-pages',
    accountId: account.id,
    accountName: account.name,
    projectName: projName,
    kvNamespaceId: kvInfo.id,
    kvTitle: kvInfo.title,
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
    domainBinding,
    subscription,
    steps,
  };
}

export async function recoverProjectViaApi(params: {
  token: string;
  accountId: string;
  target: 'worker' | 'pages';
  projectName: string;
  studioOrigin?: string;
}): Promise<ActiveDeployment> {
  const token = assertValidApiToken(params.token);
  let kvId = '';
  let defaultHost = '';
  let activeHost = '';

  if (params.target === 'pages') {
    const proj = await cfRequest<{
      name: string;
      subdomain?: string;
      domains?: string[];
      deployment_configs?: {
        production?: {
          kv_namespaces?: Record<string, { namespace_id?: string }>;
          env_vars?: Record<string, { value?: string }>;
        };
      };
    }>(token, `/accounts/${params.accountId}/pages/projects/${encodeURIComponent(params.projectName)}`);
    defaultHost = proj.subdomain || `${params.projectName}.pages.dev`;
    const customDomains = (proj.domains || []).filter((d) => !d.endsWith('.pages.dev'));
    activeHost = customDomains[0] || defaultHost;
    kvId = proj.deployment_configs?.production?.kv_namespaces?.KV?.namespace_id || '';
  } else {
    const subRes = await cfRequest<{ subdomain?: string }>(
      token,
      `/accounts/${params.accountId}/workers/subdomain`
    ).catch(() => ({ subdomain: '' }));
    defaultHost = subRes?.subdomain
      ? `${params.projectName}.${subRes.subdomain}.workers.dev`
      : `${params.projectName}.workers.dev`;
    activeHost = defaultHost;

    // Discover KV namespace bound by convention `<projectName>-kv`
    const kvs = await cfRequest<Array<{ id: string; title: string }>>(
      token,
      `/accounts/${params.accountId}/storage/kv/namespaces?per_page=100`
    );
    const match = kvs.find((k) => k.title === `${params.projectName}-kv` || k.title === params.projectName);
    kvId = match?.id || '';
  }

  const meta = kvId ? await kvGetMeta(token, params.accountId, kvId) : null;
  if (!meta?.uuid) {
    throw new CloudflareApiError(
      `Could not find CFcat KV metadata ("meta.uuid") for ${params.projectName}.`,
      400
    );
  }

  if (meta.custom_domain) activeHost = meta.custom_domain;
  const ech = normalizeEchConfig(meta.ech);
  const wsPath = normalizeWsPath(meta.ws_path || '/');
  const nodePrefix = meta.node_prefix || 'CFcat';
  const adminPath = normalizeAdminPath(meta.admin_path);
  const subToken = (meta.sub_token || '').trim() || undefined;
  const subEnabled = meta.sub_enabled !== false;
  const tunnelEnabled = meta.tunnel_enabled !== false;
  const allowedCountries = parseCountryListInput(meta.owner_policy?.allowed_countries ?? meta.allowed_countries);
  const allowedIps = parseIpAllowListInput(meta.owner_policy?.allowed_ips ?? meta.allowed_ips);

  const subscription = buildSubscriptionBundle({
    host: activeHost,
    uuid: meta.uuid,
    subToken,
    adminPath,
    wsPath,
    nodePrefix,
    endpoints: meta.endpoints?.length ? meta.endpoints : DEFAULT_ENDPOINTS,
    ech,
    studioOrigin: params.studioOrigin,
  });

  return {
    mode: params.target === 'worker' ? 'api-worker' : 'api-pages',
    accountId: params.accountId,
    accountName: params.accountId.slice(0, 8),
    projectName: params.projectName,
    kvNamespaceId: kvId,
    defaultHost,
    activeHost,
    uuid: meta.uuid,
    adminPassword: meta.admin_password || '',
    adminPath,
    subToken,
    subEnabled,
    tunnelEnabled,
    allowedCountries,
    allowedIps,
    ownerPolicy: {
      ...meta.owner_policy,
      allowed_countries: allowedCountries,
      allowed_ips: allowedIps,
    },
    wsPath,
    strictWsPath: meta.strict_ws_path !== undefined ? Boolean(meta.strict_ws_path) : wsPath.split('?')[0] !== '/',
    proxyIp: meta.proxy_ip || '',
    outboundProxy: meta.outbound_proxy || '',
    disguiseUrl: meta.disguise_url || '',
    nodePrefix,
    ech,
    domainBinding: null,
    subscription,
  };
}

export async function hotUpdateKvViaApi(params: {
  token: string;
  accountId: string;
  projectName: string;
  kvNamespaceId?: string;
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
  const token = assertValidApiToken(params.token);
  let kvId = (params.kvNamespaceId || '').trim();
  if (!kvId) {
    try {
      const proj = await cfRequest<{
        deployment_configs?: { production?: { kv_namespaces?: Record<string, { namespace_id?: string }> } };
      }>(token, `/accounts/${params.accountId}/pages/projects/${encodeURIComponent(params.projectName)}`);
      kvId = proj.deployment_configs?.production?.kv_namespaces?.KV?.namespace_id || '';
    } catch {
      const kvs = await cfRequest<Array<{ id: string; title: string }>>(
        token,
        `/accounts/${params.accountId}/storage/kv/namespaces?per_page=100`
      );
      kvId = kvs.find((k) => k.title === `${params.projectName}-kv`)?.id || '';
    }
  }
  if (!kvId) {
    throw new CloudflareApiError('Bound Workers KV namespace not found; pass kvNamespaceId explicitly.', 400);
  }

  const existing = (await kvGetMeta(token, params.accountId, kvId)) || {};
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
  const nextWsPath =
    params.wsPath !== undefined ? normalizeWsPath(params.wsPath) : existing.ws_path || '/';

  const nextMeta: EdgeMetaConfig = {
    ...existing,
    project_name: existing.project_name || params.projectName,
    deploy_target: existing.deploy_target,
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

  await kvPutMeta(token, params.accountId, kvId, nextMeta);

  const activeHost =
    nextMeta.custom_domain ||
    (nextMeta.deploy_target === 'worker' ? `${params.projectName}.workers.dev` : `${params.projectName}.pages.dev`);

  const subscription = buildSubscriptionBundle({
    host: activeHost,
    uuid: nextMeta.uuid,
    subToken: nextMeta.sub_token || undefined,
    adminPath: nextMeta.admin_path,
    wsPath: nextMeta.ws_path,
    nodePrefix: nextMeta.node_prefix,
    endpoints: nextMeta.endpoints,
    ech: nextMeta.ech,
    studioOrigin: params.studioOrigin,
  });

  return {
    kvNamespaceId: kvId,
    meta: nextMeta,
    subscription,
  };
}

function inferRootDomain(hostname: string): string {
  const clean = normalizeHost(hostname);
  const parts = clean.split('.');
  if (parts.length <= 2) return clean;
  const sldSet = new Set(['com', 'net', 'org', 'gov', 'edu', 'co', 'ac']);
  const lastTwo = parts.slice(-2).join('.');
  if (
    (parts.length >= 3 && sldSet.has(parts[parts.length - 2]) && parts[parts.length - 1].length === 2) ||
    FREE_SLD_SUFFIXES.has(lastTwo)
  ) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

export async function bindCustomDomainToPages(params: {
  token: string;
  accountId: string;
  projectName: string;
  pagesDevDomain: string;
  rawHostname: string;
  explicitZoneRoot?: string;
  kvNamespaceId?: string;
}): Promise<DomainBindingResult> {
  const token = assertValidApiToken(params.token);
  let hostname = normalizeHost(params.rawHostname);
  if (hostname.endsWith('.pages.dev') || hostname.endsWith('.workers.dev')) {
    throw new CloudflareApiError('Provide your own custom domain rather than pages.dev or workers.dev.', 400);
  }

  const zones = await cfRequest<Array<{ id: string; name: string; status: string; name_servers?: string[] }>>(
    token,
    '/zones?per_page=50'
  );
  let targetZone = zones
    .filter((z) => hostname === z.name || hostname.endsWith(`.${z.name}`))
    .sort((a, b) => b.name.length - a.name.length)[0];

  if (!targetZone) {
    const rootDomain = params.explicitZoneRoot?.trim().toLowerCase() || inferRootDomain(hostname);
    targetZone = await cfRequest<{ id: string; name: string; status: string; name_servers?: string[] }>(
      token,
      '/zones',
      {
        method: 'POST',
        body: JSON.stringify({ account: { id: params.accountId }, name: rootDomain, type: 'full' }),
      }
    );
  }

  if (targetZone.status !== 'active') {
    await cfRequest<unknown>(token, `/zones/${targetZone.id}/activation_check`, { method: 'PUT' }).catch(() => null);
    const refreshed = await cfRequest<{ id: string; name: string; status: string; name_servers?: string[] }>(
      token,
      `/zones/${targetZone.id}`
    ).catch(() => null);
    if (refreshed?.id) targetZone = refreshed;
  }

  if (targetZone.status !== 'active') {
    return {
      bound: false,
      status: 'pending_ns',
      hostname,
      zoneName: targetZone.name,
      zoneId: targetZone.id,
      nameServers: targetZone.name_servers || [],
      cnameTarget: params.pagesDevDomain,
      message: `Zone ${targetZone.name} is awaiting nameserver activation.`,
    };
  }

  if (hostname === targetZone.name) {
    hostname = `node.${targetZone.name}`;
  }

  let sslStatus = 'initializing';
  const existingDomains = await cfRequest<Array<{ name: string; status?: string }>>(
    token,
    `/accounts/${params.accountId}/pages/projects/${encodeURIComponent(params.projectName)}/domains`
  ).catch(() => []);
  const matched = existingDomains.find((d) => d.name.toLowerCase() === hostname);

  if (matched) {
    sslStatus = matched.status || 'active';
  } else {
    const added = await cfRequest<{ status?: string }>(
      token,
      `/accounts/${params.accountId}/pages/projects/${encodeURIComponent(params.projectName)}/domains`,
      { method: 'POST', body: JSON.stringify({ name: hostname }) }
    );
    sslStatus = added?.status || 'initializing';
  }

  const existingRecords = await cfRequest<
    Array<{ id: string; type: string; content: string; proxied?: boolean }>
  >(token, `/zones/${targetZone.id}/dns_records?name=${encodeURIComponent(hostname)}`);
  const cname = existingRecords.find((r) => r.type === 'CNAME');
  const cnameBody = JSON.stringify({
    type: 'CNAME',
    name: hostname,
    content: params.pagesDevDomain,
    ttl: 1,
    proxied: true,
  });
  if (!cname) {
    await cfRequest<unknown>(token, `/zones/${targetZone.id}/dns_records`, {
      method: 'POST',
      body: cnameBody,
    });
  } else if (cname.content !== params.pagesDevDomain || !cname.proxied) {
    await cfRequest<unknown>(token, `/zones/${targetZone.id}/dns_records/${cname.id}`, {
      method: 'PUT',
      body: cnameBody,
    });
  }

  if (sslStatus !== 'active') {
    await cfRequest<unknown>(
      token,
      `/accounts/${params.accountId}/pages/projects/${encodeURIComponent(params.projectName)}/domains/${encodeURIComponent(hostname)}`,
      { method: 'PATCH', body: '{}' }
    ).catch(() => null);
  }

  if (params.kvNamespaceId) {
    const meta = (await kvGetMeta(token, params.accountId, params.kvNamespaceId)) || {};
    await kvPutMeta(token, params.accountId, params.kvNamespaceId, {
      uuid: meta.uuid || crypto.randomUUID(),
      ws_path: meta.ws_path || '/',
      proxy_ip: meta.proxy_ip || '',
      outbound_proxy: meta.outbound_proxy || '',
      node_prefix: meta.node_prefix || 'CFcat',
      ...meta,
      custom_domain: hostname,
      updated_at: new Date().toISOString(),
    }).catch(() => null);
  }

  const domainHealth = await diagnoseDomainHealth({
    host: hostname,
    token,
    accountId: params.accountId,
    projectName: params.projectName,
    knownCfStatus: sslStatus,
  });

  return {
    bound: true,
    status: 'active',
    sslStatus: domainHealth.cfStatus,
    domainHealth,
    hostname,
    zoneName: targetZone.name,
    zoneId: targetZone.id,
    cnameTarget: params.pagesDevDomain,
    message: `Bound ${hostname} -> ${params.pagesDevDomain} (SSL: ${domainHealth.cfStatus}).`,
  };
}

export async function diagnoseDomainHealth(params: {
  host: string;
  token?: string;
  accountId?: string;
  projectName?: string;
  knownCfStatus?: string;
  retryValidation?: boolean;
}): Promise<DomainHealthReport> {
  const cleanHost = normalizeHost(params.host);
  let cfStatus = params.knownCfStatus || 'unknown';

  if (params.token?.trim() && params.accountId && params.projectName && !cleanHost.endsWith('.pages.dev') && !cleanHost.endsWith('.workers.dev')) {
    try {
      const token = assertValidApiToken(params.token);
      const path = `/accounts/${params.accountId}/pages/projects/${encodeURIComponent(params.projectName)}/domains/${encodeURIComponent(cleanHost)}`;
      let info = await cfRequest<{ status?: string }>(token, path);
      if (info?.status) cfStatus = info.status.toLowerCase();
      if (params.retryValidation && cfStatus !== 'active') {
        await cfRequest<unknown>(token, path, { method: 'PATCH', body: '{}' }).catch(() => null);
        info = await cfRequest<{ status?: string }>(token, path);
        if (info?.status) cfStatus = info.status.toLowerCase();
      }
    } catch {
      // ignore if worker domain or no token
    }
  }

  if (isCloudflareEdgeRuntime()) {
    let ok = false;
    try {
      const resp = await fetch(`https://${cleanHost}/health`);
      ok = resp.ok;
    } catch {
      ok = false;
    }
    return {
      host: cleanHost,
      cfStatus: ok ? 'active' : cfStatus,
      tlsReachable: ok,
      sniBlocked: false,
      echReady: true,
      readyState: ok || cfStatus === 'active' ? 'ready' : 'checking',
      headline: ok ? 'Domain reachable over HTTPS' : 'Waiting for certificate or DNS propagation',
      detail: ok ? 'Edge health endpoint returned HTTP 200.' : 'Retry in 30 to 60 seconds.',
    };
  }

  const [hostProbe, echProbe] = await Promise.all([
    probeTlsHttpRtt('104.17.147.22', 443, cleanHost),
    probeTlsHttpRtt('104.17.147.22', 443, 'cloudflare-ech.com'),
  ]);

  if (hostProbe.ok) {
    return {
      host: cleanHost,
      cfStatus: cfStatus === 'unknown' ? 'active' : cfStatus,
      tlsReachable: true,
      sniBlocked: false,
      echReady: echProbe.ok,
      readyState: 'ready',
      headline: 'Domain and TLS certificate active',
      detail: `Direct TLS handshake succeeded (${hostProbe.latencyMs}ms).`,
    };
  }

  if (cfStatus !== 'unknown' && cfStatus !== 'active') {
    return {
      host: cleanHost,
      cfStatus,
      tlsReachable: false,
      sniBlocked: false,
      echReady: echProbe.ok,
      readyState: 'ssl_pending',
      headline: 'Cloudflare SSL certificate is provisioning',
      detail: 'Usually completes in 30 to 90 seconds. Keep polling before importing.',
    };
  }

  if ((hostProbe.errorCode === 'ECONNRESET' || hostProbe.errorCode === 'ETIMEDOUT') && echProbe.ok) {
    return {
      host: cleanHost,
      cfStatus,
      tlsReachable: false,
      sniBlocked: true,
      echReady: true,
      readyState: 'sni_blocked',
      headline: 'Plain SNI appears restricted locally; ECH path is clear',
      detail: 'Enable ECH in Clash Meta or sing-box subscriptions to connect cleanly.',
    };
  }

  return {
    host: cleanHost,
    cfStatus,
    tlsReachable: false,
    sniBlocked: false,
    echReady: echProbe.ok,
    readyState: 'checking',
    headline: 'Awaiting DNS or TLS readiness',
    detail: hostProbe.errorMsg || 'Retry check shortly.',
  };
}
