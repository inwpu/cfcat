import type {
  ActiveDeployment,
  DomainBindingResult,
  DomainHealthReport,
  EchConfig,
  NodeProbeResult,
  ProxyIpResult,
  SubscriptionBundle,
} from '../../shared/types.ts';

export interface WranglerStatusData {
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

export interface TokenInspectionData {
  tokenStatus: string;
  accounts: Array<{ id: string; name: string }>;
  defaultAccountId: string;
  canManageZones: boolean;
  zones: Array<{ id: string; name: string; status: string }>;
  canManagePages: boolean;
  canManageWorkers: boolean;
  workersSubdomain: string;
  existingProjects: Array<{
    target: 'worker' | 'pages';
    name: string;
    host: string;
    domains: string[];
    createdOn?: string;
  }>;
}

export interface HuntResponseData {
  mode: string;
  region?: string;
  regionLabel?: string;
  elapsedSec?: number;
  sources?: string[];
  harvestedTotal: number;
  coarseResidential?: number;
  total: number;
  reachable: number;
  cfVerifiedCount: number;
  residentialCount: number;
  localProxySniffWarning?: string;
  results: ProxyIpResult[];
}

export interface ProbeResponseData {
  host: string;
  tested: number;
  reachable: number;
  echFallbackCount: number;
  results: NodeProbeResult[];
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, init);
  const parsed = (await resp.json().catch(() => null)) as
    | { ok: true; data: T }
    | { ok: false; error?: string }
    | null;
  if (!resp.ok || !parsed || !parsed.ok) {
    throw new Error((parsed && 'error' in parsed && parsed.error) || `HTTP ${resp.status}`);
  }
  return parsed.data;
}

function postJson<T>(url: string, body: unknown): Promise<T> {
  return requestJson<T>(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

export function buildPrefilledTokenUrl(includeDns: boolean, includeWorkers: boolean): string {
  const perms: Array<{ key: string; type: string }> = [
    { key: 'account_settings', type: 'read' },
    { key: 'workers_kv_storage', type: 'edit' },
    { key: 'page', type: 'edit' },
  ];
  if (includeWorkers) perms.push({ key: 'workers_scripts', type: 'edit' });
  if (includeDns) {
    perms.push({ key: 'zone', type: 'edit' }, { key: 'dns', type: 'edit' });
  }
  const params = new URLSearchParams({
    permissionGroupKeys: JSON.stringify(perms),
    accountId: '*',
    zoneId: 'all',
    name: 'cfcat-workbench',
  });
  return `https://dash.cloudflare.com/profile/api-tokens?${params.toString()}`;
}

export const getWranglerStatusApi = (refresh = false) =>
  requestJson<WranglerStatusData>(refresh ? '/api/wrangler/status?refresh=1' : '/api/wrangler/status');

export const deployWranglerApi = (payload: {
  workerName: string;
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
}) => postJson<ActiveDeployment>('/api/wrangler/deploy', payload);

export const verifyTokenApi = (token: string) =>
  postJson<TokenInspectionData>('/api/verify-token', { token });

export const deployTokenApi = (payload: {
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
}) => postJson<ActiveDeployment>('/api/deploy', payload);

export const recoverProjectApi = (payload: {
  token: string;
  accountId: string;
  target: 'worker' | 'pages';
  projectName: string;
}) => postJson<ActiveDeployment>('/api/recover', payload);

export const updateKvConfigApi = (payload: {
  useWrangler?: boolean;
  token?: string;
  accountId?: string;
  projectName?: string;
  kvNamespaceId?: string;
  host?: string;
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
  endpoints?: Array<{ host: string; port: number; label: string; region?: string }>;
  endpointsText?: string;
}) =>
  postJson<{
    kvNamespaceId: string;
    meta: Record<string, unknown>;
    subscription: SubscriptionBundle;
  }>('/api/kv-update', payload);

export const bindDomainApi = (payload: {
  token: string;
  accountId: string;
  projectName: string;
  pagesDevDomain: string;
  hostname: string;
  zoneRoot?: string;
  kvNamespaceId?: string;
  uuid?: string;
  subToken?: string;
  adminPath?: string;
  wsPath?: string;
  nodePrefix?: string;
  ech?: Partial<EchConfig>;
}) =>
  postJson<{ domainBinding: DomainBindingResult; subscription: SubscriptionBundle | null }>(
    '/api/bind-domain',
    payload
  );

export const checkDomainHealthApi = (payload: {
  host: string;
  token?: string;
  accountId?: string;
  projectName?: string;
  retryValidation?: boolean;
}) => postJson<DomainHealthReport>('/api/check-domain', payload);

export const huntProxyIpsApi = (payload: { region: string; customFeedUrl?: string }) =>
  postJson<HuntResponseData>('/api/proxyip/hunt', payload);

export const screenProxyIpsApi = (candidatesText: string) =>
  postJson<HuntResponseData>('/api/proxyip/screen', { candidatesText });

export const probeNodesApi = (payload: {
  host: string;
  uuid: string;
  wsPath?: string;
  nodes?: Array<{ id?: number; label: string; server: string; port: number; tls: boolean }>;
}) => postJson<ProbeResponseData>('/api/probe-nodes', payload);

export const quickSubApi = (payload: {
  host: string;
  uuid: string;
  subToken?: string;
  adminPath?: string;
  wsPath?: string;
  nodePrefix?: string;
  ech?: Partial<EchConfig>;
  endpointsText?: string;
}) => postJson<{ subscription: SubscriptionBundle }>('/api/quick-sub', payload);
