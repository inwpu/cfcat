/**
 * SSRF protection, DNS-Rebinding-safe lookup, Global API Key guard, and in-memory rate limiting.
 */

export const ALLOWED_CF_PROXY_PORTS = new Set<number>([
  443, 2053, 2083, 2087, 2096, 8443,
  80, 8080, 8880, 2052, 2082, 2086, 2095,
]);

function isPublicIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return false;

  const [a, b, c] = nums;
  if (a === 0 || a === 10 || a === 127) return false;
  if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
  if (a === 169 && b === 254) return false; // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 192 && b === 88 && c === 99) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  if (a >= 224) return false;
  return true;
}

export function isPublicRoutableIp(rawIp: string): boolean {
  const ip = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!ip) return false;

  if (ip.includes('.')) {
    if (ip.startsWith('::ffff:')) return isPublicIpv4(ip.slice(7));
    return isPublicIpv4(ip);
  }

  if (ip === '::' || ip === '::1') return false;
  if (ip.startsWith('fc') || ip.startsWith('fd')) return false;
  if (/^fe[89ab][0-9a-f]/i.test(ip)) return false;
  if (ip.startsWith('ff')) return false;
  if (ip.startsWith('::ffff:')) {
    const segs = ip.slice(7).split(':');
    if (segs.length === 2) {
      const hi = parseInt(segs[0], 16);
      const lo = parseInt(segs[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        return isPublicIpv4(`${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`);
      }
    }
    return false;
  }

  return /^[0-9a-f:]+$/.test(ip) && ip.includes(':');
}

export function isAllowedHostname(rawHost: string): boolean {
  const host = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host.length > 253) return false;
  if (/[\s/@\\?#]/.test(host)) return false;

  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa')
  ) {
    return false;
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    return isPublicRoutableIp(host);
  }
  return host.includes('.') && /^[a-z0-9.-]+$/.test(host);
}

export function isAllowedProbeTarget(address: string, port: number): boolean {
  if (!Number.isInteger(port) || !ALLOWED_CF_PROXY_PORTS.has(port)) return false;
  return isAllowedHostname(address);
}

export function isAllowedProxyCandidatePort(port: number): boolean {
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

export function createSafeDnsLookup(dnsMod: typeof import('node:dns')) {
  return (
    hostname: string,
    options: unknown,
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | Array<{ address: string; family: number }>,
      family?: number
    ) => void
  ) => {
    const opts = (typeof options === 'object' && options !== null ? options : {}) as {
      all?: boolean;
      family?: number;
    };

    const clean = hostname.trim().replace(/^\[|\]$/g, '');
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean) || clean.includes(':')) {
      if (!isPublicRoutableIp(clean)) {
        const err = new Error(`Blocked non-public address: ${hostname}`) as NodeJS.ErrnoException;
        err.code = 'ESSRF_BLOCKED';
        callback(err, '');
        return;
      }
      const fam = clean.includes(':') ? 6 : 4;
      if (opts.all) callback(null, [{ address: clean, family: fam }]);
      else callback(null, clean, fam);
      return;
    }

    const lookupFn = dnsMod.lookup as unknown as (
      h: string,
      o: Record<string, unknown>,
      cb: (
        err: NodeJS.ErrnoException | null,
        result: string | Array<{ address: string; family: number }>,
        family?: number
      ) => void
    ) => void;

    lookupFn(hostname, opts, (err, result, family) => {
      if (err) {
        callback(err, '');
        return;
      }
      if (Array.isArray(result)) {
        const safeList = result.filter((item) => isPublicRoutableIp(item.address));
        if (safeList.length === 0) {
          const blocked = new Error(`Hostname resolved to restricted IP: ${hostname}`) as NodeJS.ErrnoException;
          blocked.code = 'ESSRF_BLOCKED';
          callback(blocked, '');
          return;
        }
        callback(null, safeList);
        return;
      }
      if (!isPublicRoutableIp(String(result))) {
        const blocked = new Error(`Hostname resolved to restricted IP: ${hostname}`) as NodeJS.ErrnoException;
        blocked.code = 'ESSRF_BLOCKED';
        callback(blocked, '');
        return;
      }
      callback(null, String(result), family);
    });
  };
}

export function isGlobalApiKey(token: string): boolean {
  return /^[a-f0-9]{37}$/.test(token.trim());
}

const rateBuckets = new Map<string, { count: number; resetAt: number }>();

export function checkRateLimit(bucketKey: string, limitPerMinute: number): boolean {
  const now = Date.now();
  if (rateBuckets.size > 2000) {
    for (const [k, v] of rateBuckets.entries()) {
      if (v.resetAt <= now) rateBuckets.delete(k);
    }
  }
  const current = rateBuckets.get(bucketKey);
  if (!current || current.resetAt <= now) {
    rateBuckets.set(bucketKey, { count: 1, resetAt: now + 60_000 });
    return true;
  }
  if (current.count >= limitPerMinute) return false;
  current.count += 1;
  return true;
}

export function isCloudflareEdgeRuntime(): boolean {
  return (
    typeof globalThis !== 'undefined' &&
    ('WebSocketPair' in globalThis ||
      (typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers'))
  );
}

const ALLOWED_LOCAL_HOSTNAMES = new Set(['127.0.0.1', 'localhost', '[::1]']);

export function extractHostHeaderHostname(rawHost: string | undefined | null): string {
  const trimmed = String(rawHost || '').trim().toLowerCase();
  if (!trimmed) return '';
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    if (end === -1) return '';
    const rest = trimmed.slice(end + 1);
    if (rest && !/^:\d{1,5}$/.test(rest)) return '';
    return trimmed.slice(0, end + 1);
  }
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx !== -1) {
    const portPart = trimmed.slice(colonIdx + 1);
    if (!/^\d{1,5}$/.test(portPart)) return '';
    return trimmed.slice(0, colonIdx);
  }
  return trimmed;
}

export function isAllowedLocalHostHeader(rawHost: string | undefined | null): boolean {
  return ALLOWED_LOCAL_HOSTNAMES.has(extractHostHeaderHostname(rawHost));
}

export function isLoopbackBindHost(rawHost: string | undefined | null): boolean {
  const clean = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return clean === '127.0.0.1' || clean === '::1' || clean === 'localhost';
}

export function sanitizeErrorMessage(raw: unknown, fallback = 'Request failed'): string {
  const text = raw instanceof Error ? raw.message : typeof raw === 'string' ? raw : '';
  if (!text) return fallback;
  const firstLine = text.split(/\r?\n/)[0]?.trim() || fallback;
  const redacted = firstLine
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
    .replace(/\b(cf[a-z]{2}_[A-Za-z0-9_-]{10,})/gi, '[REDACTED_TOKEN]')
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, '$1***:***@')
    .replace(/\b[a-f0-9]{37}\b/gi, '[REDACTED_KEY]')
    .replace(/\s+at\s+\S+\s*\([^)]*\)/g, '');
  return redacted.slice(0, 240) || fallback;
}
