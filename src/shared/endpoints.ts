import type { EndpointEntry } from './types.ts';

/**
 * Curated hybrid Cloudflare edge entrypoints:
 * - Official Anycast IPv4 addresses across standard Cloudflare TLS ports (443/2053/2083/2087/2096/8443)
 * - Clean CF-fronted Anycast hostnames for regional diversity
 */
export const DEFAULT_ENDPOINTS: EndpointEntry[] = [
  { host: '104.17.147.22', port: 443, label: 'CF-Anycast-01', region: 'Anycast IPv4', tls: true },
  { host: '104.18.42.54', port: 443, label: 'CF-Anycast-02', region: 'Anycast IPv4', tls: true },
  { host: '104.21.16.1', port: 443, label: 'CF-Anycast-03', region: 'Anycast IPv4', tls: true },
  { host: '104.18.22.67', port: 443, label: 'CF-Anycast-04', region: 'Anycast IPv4', tls: true },
  { host: '104.17.176.174', port: 2096, label: 'CF-Anycast-05', region: 'Anycast :2096', tls: true },
  { host: '104.18.21.67', port: 2087, label: 'CF-Anycast-06', region: 'Anycast :2087', tls: true },
  { host: '172.64.145.202', port: 2083, label: 'CF-Anycast-07', region: 'Anycast :2083', tls: true },
  { host: '172.67.160.1', port: 2053, label: 'CF-Anycast-08', region: 'Anycast :2053', tls: true },
  { host: '104.16.155.172', port: 2087, label: 'CF-Anycast-09', region: 'Anycast :2087', tls: true },
  { host: '104.26.10.1', port: 2083, label: 'CF-Anycast-10', region: 'Anycast :2083', tls: true },
  { host: '104.17.51.91', port: 2096, label: 'CF-Anycast-11', region: 'Anycast :2096', tls: true },
  { host: '104.18.42.54', port: 8443, label: 'CF-Anycast-12', region: 'Anycast :8443', tls: true },
  { host: 'visa.cn', port: 443, label: 'Edge-CN-Visa', region: 'APAC Route', tls: true },
  { host: 'www.visa.com.hk', port: 443, label: 'Edge-HK-Visa', region: 'Hong Kong', tls: true },
  { host: 'www.visa.com.sg', port: 443, label: 'Edge-SG-Visa', region: 'Singapore', tls: true },
  { host: 'www.visa.co.jp', port: 443, label: 'Edge-JP-Visa', region: 'Japan', tls: true },
  { host: 'www.visa.com.tw', port: 443, label: 'Edge-TW-Visa', region: 'Taiwan', tls: true },
  { host: 'www.visakorea.com', port: 443, label: 'Edge-KR-Visa', region: 'Korea', tls: true },
  { host: 'usa.visa.com', port: 443, label: 'Edge-US-Visa', region: 'United States', tls: true },
  { host: 'icook.hk', port: 443, label: 'Edge-HK-iCook', region: 'Hong Kong', tls: true },
  { host: 'icook.tw', port: 443, label: 'Edge-TW-iCook', region: 'Taiwan', tls: true },
  { host: 'shopify.com', port: 443, label: 'Edge-Global-Shopify', region: 'Global Anycast', tls: true },
  { host: 'time.is', port: 443, label: 'Edge-Global-Time', region: 'Global Anycast', tls: true },
  { host: 'skk.moe', port: 443, label: 'Edge-APAC-SKK', region: 'APAC Optimal', tls: true },
];

export const DEFAULT_ECH_CONFIG = {
  enabled: true,
  dns: 'https://dns.alidns.com/dns-query',
  sni: 'cloudflare-ech.com',
};

export function parseEndpointsText(rawText: string, maxItems = 80): EndpointEntry[] {
  const out: EndpointEntry[] = [];
  const seen = new Set<string>();

  for (const rawLine of String(rawText || '').slice(0, 65_536).split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    let label = '';
    const hashIdx = line.indexOf('#');
    if (hashIdx >= 0) {
      label = line.slice(hashIdx + 1).trim();
      line = line.slice(0, hashIdx).trim();
    }
    if (!line) continue;

    let host = line;
    let port = 443;

    if (line.startsWith('[') && line.includes(']:')) {
      const idx = line.lastIndexOf(']:');
      const pNum = Number(line.slice(idx + 2));
      if (Number.isInteger(pNum) && pNum >= 1 && pNum <= 65535) {
        host = line.slice(1, idx);
        port = pNum;
      }
    } else if (!line.endsWith(']') && line.indexOf(':') === line.lastIndexOf(':') && line.includes(':')) {
      const [h, p] = line.split(':');
      const pNum = Number(p);
      if (Number.isInteger(pNum) && pNum >= 1 && pNum <= 65535) {
        host = h.trim();
        port = pNum;
      }
    }

    host = host.replace(/^\[|\]$/g, '').trim();
    if (!host || /\s/.test(host)) continue;

    const key = `${host.toLowerCase()}:${port}`;
    if (seen.has(key)) continue;
    seen.add(key);

    out.push({
      host,
      port,
      label: label || `Custom-${String(out.length + 1).padStart(2, '0')}`,
      region: 'Custom',
      tls: true,
    });
    if (out.length >= maxItems) break;
  }

  return out;
}
