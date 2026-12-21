export interface EndpointEntry {
  host: string;
  port: number;
  label: string;
  region?: string;
  tls?: boolean;
}

export interface NodeItem {
  id: number;
  label: string;
  server: string;
  port: number;
  region: string;
  tls: boolean;
  uri: string;
}

export interface EchConfig {
  enabled: boolean;
  dns: string;
  sni: string;
}

export interface OwnerPolicy {
  allowed_countries?: string[];
  allowed_ips?: string[];
  blocked_ports?: number[];
}

export interface EdgeMetaConfig {
  project_name?: string;
  deploy_target?: 'worker' | 'pages';
  uuid: string;
  admin_password?: string;
  admin_path?: string;
  sub_token?: string;
  sub_enabled?: boolean;
  tunnel_enabled?: boolean;
  ws_path: string;
  strict_ws_path?: boolean;
  proxy_ip: string;
  outbound_proxy: string;
  node_prefix: string;
  custom_domain?: string;
  disguise_url?: string;
  owner_policy?: OwnerPolicy;
  allowed_countries?: string[];
  allowed_ips?: string[];
  blocked_ports?: number[];
  ech?: EchConfig;
  endpoints?: EndpointEntry[];
  created_at?: string;
  updated_at?: string;
}

export interface SubscriptionBundle {
  host: string;
  uuid: string;
  subToken?: string;
  adminPath?: string;
  wsPath: string;
  ech: EchConfig;
  adminUrl: string;
  universalUrl: string;
  clashUrl: string;
  singboxUrl: string;
  base64Url: string;
  statelessBase64Url?: string;
  statelessClashUrl?: string;
  statelessSingboxUrl?: string;
  deepLinks: {
    clash: string;
    shadowrocket: string;
    v2rayng: string;
  };
  clashYaml: string;
  singboxJson: string;
  base64Content: string;
  nodes: NodeItem[];
}

export interface DomainHealthReport {
  host: string;
  cfStatus: string;
  tlsReachable: boolean;
  sniBlocked: boolean;
  echReady: boolean;
  readyState: 'ready' | 'ssl_pending' | 'sni_blocked' | 'checking';
  headline: string;
  detail: string;
}

export interface DomainBindingResult {
  bound: boolean;
  status: 'active' | 'pending_ns' | 'error';
  sslStatus?: string;
  domainHealth?: DomainHealthReport;
  hostname: string;
  zoneName: string;
  zoneId: string;
  nameServers?: string[];
  cnameTarget?: string;
  message: string;
}

export interface NodeProbeResult {
  id?: number;
  label: string;
  server: string;
  port: number;
  tls: boolean;
  ok: boolean;
  mode?: 'direct' | 'ech';
  latencyMs: number | null;
  detail: string;
}

export type ProxyIpGrade =
  | 'RESIDENTIAL_STRONG'
  | 'RESIDENTIAL_CANDIDATE'
  | 'MOBILE'
  | 'PROXY_FLAGGED'
  | 'DATACENTER'
  | 'UNKNOWN'
  | 'NOT_CF_PROXY'
  | 'NON_PUBLIC'
  | 'UNREACHABLE';

export interface ProxyIpResult {
  raw: string;
  host: string;
  port: number;
  remark: string;
  source: string;
  ip: string | null;
  traceIp: string;
  cfProxyOk: boolean | null;
  cfColo: string;
  reachable: boolean;
  latencyMs: number | null;
  connError: string | null;
  grade: ProxyIpGrade;
  gradeLabel: string;
  sortRank: number;
  countryCode: string;
  city: string;
  isp: string;
  asn: string;
  reverseDns: string;
  hosting: boolean | null;
  proxy: boolean | null;
  mobile: boolean | null;
  lookupError: string | null;
}

export interface DeployStepLog {
  step: string;
  status: 'done' | 'warn';
  detail: string;
}

export interface ActiveDeployment {
  mode: 'wrangler' | 'api-worker' | 'api-pages' | 'quick';
  accountId: string;
  accountName: string;
  projectName: string;
  kvNamespaceId: string;
  kvTitle?: string;
  defaultHost: string;
  activeHost: string;
  uuid: string;
  adminPassword: string;
  adminPath?: string;
  subToken?: string;
  subEnabled?: boolean;
  tunnelEnabled?: boolean;
  allowedCountries?: string[];
  allowedIps?: string[];
  ownerPolicy?: OwnerPolicy;
  wsPath: string;
  strictWsPath: boolean;
  proxyIp: string;
  outboundProxy: string;
  disguiseUrl: string;
  nodePrefix: string;
  ech: EchConfig;
  domainBinding: DomainBindingResult | null;
  subscription: SubscriptionBundle;
  steps?: DeployStepLog[];
}
