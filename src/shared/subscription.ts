import { DEFAULT_ECH_CONFIG, DEFAULT_ENDPOINTS } from './endpoints.ts';
import type { EchConfig, EndpointEntry, NodeItem, SubscriptionBundle } from './types.ts';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

export function utf8ToBase64(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function utf8ToBase64Url(str: string): string {
  return utf8ToBase64(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function base64UrlToUtf8(b64url: string): string {
  const normalized = b64url.replace(/-/g, '+').replace(/_/g, '/');
  const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  const bin = atob(normalized + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

export function normalizeHost(raw: string): string {
  let s = String(raw || '').trim();
  if (s.includes('://')) {
    try {
      s = new URL(s).hostname || '';
    } catch {
      s = '';
    }
  }
  s = s.split('/')[0].split(':')[0].trim().toLowerCase().replace(/\.+$/, '');
  if (!s || !HOST_RE.test(s)) {
    throw new Error('Invalid hostname (expected e.g. cfcat.example.workers.dev or node.example.com)');
  }
  return s;
}

export function normalizeUuid(raw: string): string {
  const s = String(raw || '').trim().toLowerCase();
  if (!UUID_RE.test(s)) {
    throw new Error('Invalid UUID format (expected 36-character standard UUID)');
  }
  return s;
}

export function normalizeWsPath(raw?: string): string {
  let s = String(raw || '/').trim();
  if (!s) return '/';
  if (!s.startsWith('/')) s = `/${s}`;
  if (/[\s\x00-\x1f\x7f"'<>]/.test(s)) {
    throw new Error('WebSocket path contains forbidden whitespace or control characters');
  }
  return s;
}

export function normalizeAdminPath(raw?: string): string {
  let s = String(raw || '').trim();
  if (!s) return '/admin';
  if (!s.startsWith('/')) s = `/${s}`;
  s = s.replace(/\/+$/, '');
  if (!s) return '/admin';
  if (/[\s\x00-\x1f\x7f"'<>?#\\]/.test(s) || s.includes('..') || s.includes('//')) {
    throw new Error('Admin path contains forbidden characters');
  }
  const lower = s.toLowerCase();
  if (lower === '/sub' || lower.startsWith('/sub/') || lower === '/health') {
    throw new Error('Admin path cannot conflict with reserved endpoints (/sub, /health)');
  }
  if (s.length > 64) {
    throw new Error('Admin path exceeds 64 characters');
  }
  return s;
}

export function normalizeEchConfig(ech?: Partial<EchConfig> | null): EchConfig {
  return {
    enabled: ech?.enabled ?? DEFAULT_ECH_CONFIG.enabled,
    dns: (ech?.dns || '').trim() || DEFAULT_ECH_CONFIG.dns,
    sni: (ech?.sni || '').trim() || DEFAULT_ECH_CONFIG.sni,
  };
}

export function fullWsPath(wsPath: string): string {
  const clean = normalizeWsPath(wsPath);
  if (clean.includes('ed=')) return clean;
  return `${clean}${clean.includes('?') ? '&' : '?'}ed=2048`;
}

export function isPublicCfSubdomain(host: string): boolean {
  const lower = host.trim().toLowerCase();
  return lower.endsWith('.workers.dev') || lower.endsWith('.pages.dev');
}

export function buildNodeList(params: {
  host: string;
  uuid: string;
  wsPath?: string;
  nodePrefix?: string;
  endpoints?: EndpointEntry[] | null;
  ech?: Partial<EchConfig> | null;
}): NodeItem[] {
  const host = normalizeHost(params.host);
  const uuid = normalizeUuid(params.uuid);
  const wsPath = normalizeWsPath(params.wsPath);
  const prefix = (params.nodePrefix || 'CFcat').trim() || 'CFcat';
  const ech = normalizeEchConfig(params.ech);
  const eps = params.endpoints && params.endpoints.length > 0 ? params.endpoints : DEFAULT_ENDPOINTS;

  const allEps: EndpointEntry[] = [
    { host, port: 443, label: `${prefix}-Direct`, region: 'Direct Origin', tls: true },
    ...eps,
  ];

  const encodedPath = encodeURIComponent(fullWsPath(wsPath));
  const encodedHost = encodeURIComponent(host);
  const echParam = ech.enabled
    ? `&ech=${encodeURIComponent(`${ech.sni}+${ech.dns}`)}`
    : '';

  return allEps.map((ep, idx) => {
    const server = String(ep.host).trim();
    const port = Number(ep.port) || 443;
    const tls = ep.tls !== false;
    const label = String(ep.label || `${prefix}-${String(idx + 1).padStart(2, '0')}`).trim();
    const hostFmt = server.includes(':') && !server.startsWith('[') ? `[${server}]` : server;
    const sec = tls ? 'tls' : 'none';
    const uri =
      `vless://${uuid}@${hostFmt}:${port}` +
      `?encryption=none&security=${sec}&sni=${encodedHost}&fp=chrome` +
      `&type=ws&host=${encodedHost}&path=${encodedPath}${tls ? echParam : ''}` +
      `#${encodeURIComponent(label)}`;

    return {
      id: idx + 1,
      label,
      server,
      port,
      region: ep.region || 'Edge Route',
      tls,
      uri,
    };
  });
}

export function buildClashYaml(params: {
  host: string;
  uuid: string;
  wsPath?: string;
  nodePrefix?: string;
  endpoints?: EndpointEntry[] | null;
  ech?: Partial<EchConfig> | null;
}): string {
  const host = normalizeHost(params.host);
  const uuid = normalizeUuid(params.uuid);
  const pathStr = fullWsPath(params.wsPath || '/');
  const ech = normalizeEchConfig(params.ech);
  const nodes = buildNodeList(params);

  const names: string[] = [];
  const proxies = nodes.map((n) => {
    const safeName = n.label.replace(/["\r\n]/g, '');
    names.push(safeName);
    const lines = [
      `  - name: "${safeName}"`,
      '    type: vless',
      `    server: ${n.server}`,
      `    port: ${n.port}`,
      `    uuid: ${uuid}`,
      '    udp: true',
      `    tls: ${n.tls ? 'true' : 'false'}`,
      `    servername: ${host}`,
      '    client-fingerprint: chrome',
      '    network: ws',
      '    ws-opts:',
      `      path: "${pathStr}"`,
      '      headers:',
      `        Host: ${host}`,
    ];
    if (n.tls && ech.enabled) {
      lines.push('    ech-opts:', '      enable: true');
    }
    return lines.join('\n');
  });

  const nameYaml = names.map((nm) => `      - "${nm}"`).join('\n');
  return [
    '# CFcat Clash Meta (Mihomo / FlClash / Stash) Profile',
    'mixed-port: 7890',
    'allow-lan: false',
    'mode: rule',
    'log-level: info',
    'dns:',
    '  enable: true',
    '  enhanced-mode: fake-ip',
    '  nameserver:',
    '    - 223.5.5.5',
    '    - 119.29.29.29',
    '  default-nameserver:',
    '    - 223.5.5.5',
    'proxies:',
    proxies.join('\n'),
    'proxy-groups:',
    '  - name: "CFcat Select"',
    '    type: select',
    '    proxies:',
    '      - "CFcat Auto"',
    nameYaml,
    '      - DIRECT',
    '  - name: "CFcat Auto"',
    '    type: url-test',
    '    url: "https://www.gstatic.com/generate_204"',
    '    interval: 300',
    '    tolerance: 50',
    '    proxies:',
    nameYaml,
    'rules:',
    '  - DOMAIN-SUFFIX,local,DIRECT',
    '  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
    '  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
    '  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
    '  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
    '  - GEOIP,CN,DIRECT',
    '  - MATCH,CFcat Select',
    '',
  ].join('\n');
}

export function buildSingboxJson(params: {
  host: string;
  uuid: string;
  wsPath?: string;
  nodePrefix?: string;
  endpoints?: EndpointEntry[] | null;
  ech?: Partial<EchConfig> | null;
}): string {
  const host = normalizeHost(params.host);
  const uuid = normalizeUuid(params.uuid);
  const pathStr = fullWsPath(params.wsPath || '/');
  const ech = normalizeEchConfig(params.ech);
  const nodes = buildNodeList(params);

  const tags = nodes.map((n) => n.label);
  const outbounds = nodes.map((n) => ({
    type: 'vless',
    tag: n.label,
    server: n.server,
    server_port: n.port,
    uuid,
    tls: {
      enabled: n.tls,
      server_name: host,
      utls: { enabled: true, fingerprint: 'chrome' },
      ...(n.tls && ech.enabled
        ? {
            ech: {
              enabled: true,
              pq_signature_schemes_enabled: false,
            },
          }
        : {}),
    },
    transport: {
      type: 'ws',
      path: pathStr,
      headers: { Host: host },
    },
  }));

  return JSON.stringify(
    {
      log: { level: 'info' },
      dns: {
        servers: [
          { tag: 'dns_direct', address: '223.5.5.5', detour: 'direct' },
          { tag: 'dns_proxy', address: 'https://1.1.1.1/dns-query', detour: 'CFcat Select' },
        ],
        final: 'dns_proxy',
      },
      inbounds: [
        { type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 2080 },
      ],
      outbounds: [
        {
          type: 'selector',
          tag: 'CFcat Select',
          outbounds: ['CFcat Auto', ...tags, 'direct'],
          default: 'CFcat Auto',
        },
        {
          type: 'urltest',
          tag: 'CFcat Auto',
          outbounds: tags,
          url: 'https://www.gstatic.com/generate_204',
          interval: '5m',
        },
        ...outbounds,
        { type: 'direct', tag: 'direct' },
      ],
      route: {
        rules: [
          { protocol: 'dns', action: 'hijack-dns' },
          { ip_is_private: true, outbound: 'direct' },
        ],
        final: 'CFcat Select',
        auto_detect_interface: true,
      },
    },
    null,
    2
  );
}

export function buildBase64Sub(params: {
  host: string;
  uuid: string;
  wsPath?: string;
  nodePrefix?: string;
  endpoints?: EndpointEntry[] | null;
  ech?: Partial<EchConfig> | null;
}): string {
  const nodes = buildNodeList(params);
  return utf8ToBase64(nodes.map((n) => n.uri).join('\n'));
}

export interface StatelessSubPayload {
  h: string;
  u: string;
  p: string;
  n: string;
  e?: number;
}

export function encodeStatelessSub(payload: StatelessSubPayload): string {
  return utf8ToBase64Url(JSON.stringify(payload));
}

export function decodeStatelessSub(encoded: string): StatelessSubPayload {
  const parsed = JSON.parse(base64UrlToUtf8(encoded)) as Partial<StatelessSubPayload>;
  if (!parsed.h || !parsed.u) {
    throw new Error('Malformed subscription token');
  }
  return {
    h: normalizeHost(parsed.h),
    u: normalizeUuid(parsed.u),
    p: normalizeWsPath(parsed.p || '/'),
    n: String(parsed.n || 'CFcat').slice(0, 32),
    e: parsed.e === 0 ? 0 : 1,
  };
}

export function buildSubscriptionBundle(params: {
  host: string;
  uuid: string;
  wsPath?: string;
  nodePrefix?: string;
  endpoints?: EndpointEntry[] | null;
  ech?: Partial<EchConfig> | null;
  studioOrigin?: string;
  subToken?: string;
  adminPath?: string;
}): SubscriptionBundle {
  const host = normalizeHost(params.host);
  const uuid = normalizeUuid(params.uuid);
  const wsPath = normalizeWsPath(params.wsPath);
  const nodePrefix = (params.nodePrefix || 'CFcat').trim() || 'CFcat';
  const ech = normalizeEchConfig(params.ech);
  const effectiveSubToken = (params.subToken || '').trim() || uuid;
  const adminPath = normalizeAdminPath(params.adminPath);

  const nodes = buildNodeList({
    host,
    uuid,
    wsPath,
    nodePrefix,
    endpoints: params.endpoints,
    ech,
  });

  const universalUrl = `https://${host}/sub?token=${encodeURIComponent(effectiveSubToken)}`;
  const clashUrl = `${universalUrl}&target=clash`;
  const singboxUrl = `${universalUrl}&target=singbox`;
  const base64Url = `${universalUrl}&target=base64`;
  const subB64Url = utf8ToBase64(base64Url);

  let statelessBase64Url: string | undefined;
  let statelessClashUrl: string | undefined;
  let statelessSingboxUrl: string | undefined;
  if (params.studioOrigin) {
    const c = encodeStatelessSub({
      h: host,
      u: uuid,
      p: wsPath,
      n: nodePrefix,
      e: ech.enabled ? 1 : 0,
    });
    const base = `${params.studioOrigin}/api/sub?c=${encodeURIComponent(c)}`;
    statelessBase64Url = base;
    statelessClashUrl = `${base}&target=clash`;
    statelessSingboxUrl = `${base}&target=singbox`;
  }

  return {
    host,
    uuid,
    subToken: effectiveSubToken,
    adminPath,
    wsPath,
    ech,
    adminUrl: `https://${host}${adminPath}`,
    universalUrl,
    clashUrl,
    singboxUrl,
    base64Url,
    statelessBase64Url,
    statelessClashUrl,
    statelessSingboxUrl,
    deepLinks: {
      clash: `clash://install-config?url=${encodeURIComponent(clashUrl)}&name=${encodeURIComponent(nodePrefix)}`,
      shadowrocket: `shadowrocket://add/sub://${subB64Url}?remark=${encodeURIComponent(nodePrefix)}`,
      v2rayng: `v2rayng://install-sub?url=${encodeURIComponent(base64Url)}&name=${encodeURIComponent(nodePrefix)}`,
    },
    clashYaml: buildClashYaml({ host, uuid, wsPath, nodePrefix, endpoints: params.endpoints, ech }),
    singboxJson: buildSingboxJson({ host, uuid, wsPath, nodePrefix, endpoints: params.endpoints, ech }),
    base64Content: buildBase64Sub({ host, uuid, wsPath, nodePrefix, endpoints: params.endpoints, ech }),
    nodes,
  };
}
