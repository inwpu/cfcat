/**
 * Real End-to-End VLESS over WebSocket (+ TLS) penetration speed tester.
 * - Executes a genuine RFC 6455 WebSocket upgrade + masked binary VLESS v0 header
 *   targeting www.gstatic.com:80/generate_204 to verify UUID auth and real proxy RTT.
 * - Automatically detects plain-SNI reset/blocking and falls back to probing
 *   cloudflare-ech.com so users see ECH channel reachability explicitly.
 */
import type { NodeProbeResult } from '../shared/types.ts';
import {
  createSafeDnsLookup,
  isAllowedHostname,
  isAllowedProbeTarget,
  isCloudflareEdgeRuntime,
  isPublicRoutableIp,
} from './security.ts';

export const MAX_PROBE_BUFFER = 65_536;

async function resolvePublicIpViaDoh(hostname: string): Promise<string | null> {
  const urls = [
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=A`,
    `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`,
  ];
  for (const url of urls) {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), 3500);
    try {
      const resp = await fetch(url, {
        headers: { Accept: 'application/dns-json', 'User-Agent': 'cfcat/1.0' },
        signal: controller.signal,
      });
      if (!resp.ok) continue;
      const data = (await resp.json()) as { Answer?: Array<{ type: number; data: string }> };
      const hit = (data.Answer || []).find(
        (a) => a.type === 1 && isPublicRoutableIp(String(a.data || '').trim())
      );
      if (hit) return String(hit.data).trim();
    } catch {
      // try next DoH provider
    } finally {
      clearTimeout(t);
    }
  }
  return null;
}

export interface ProbeTarget {
  id?: number;
  label: string;
  server: string;
  port: number;
  tls: boolean;
}

function encodeClientBinaryFrame(payload: Uint8Array): Uint8Array {
  const maskKey = new Uint8Array(4);
  crypto.getRandomValues(maskKey);

  let headerLen = 6;
  if (payload.length >= 126 && payload.length <= 65535) headerLen = 8;
  else if (payload.length > 65535) headerLen = 14;

  const frame = new Uint8Array(headerLen + payload.length);
  frame[0] = 0x82; // FIN + binary opcode

  let offset = 2;
  if (payload.length < 126) {
    frame[1] = 0x80 | payload.length;
  } else if (payload.length <= 65535) {
    frame[1] = 0x80 | 126;
    frame[2] = (payload.length >> 8) & 0xff;
    frame[3] = payload.length & 0xff;
    offset = 4;
  } else {
    frame[1] = 0x80 | 127;
    const len = payload.length;
    frame[6] = (len >>> 24) & 0xff;
    frame[7] = (len >>> 16) & 0xff;
    frame[8] = (len >>> 8) & 0xff;
    frame[9] = len & 0xff;
    offset = 10;
  }

  frame.set(maskKey, offset);
  offset += 4;
  for (let i = 0; i < payload.length; i++) {
    frame[offset + i] = payload[i] ^ maskKey[i % 4];
  }
  return frame;
}

export function tryDecodeServerFrame(
  buf: Uint8Array
): { opcode: number; payload: Uint8Array; invalid?: boolean } | null {
  if (buf.length < 2) return null;
  const opcode = buf[0] & 0x0f;
  const masked = (buf[1] & 0x80) !== 0;
  let len = buf[1] & 0x7f;
  let offset = 2;

  if (len === 126) {
    if (buf.length < 4) return null;
    len = ((buf[2] << 8) | buf[3]) >>> 0;
    offset = 4;
  } else if (len === 127) {
    if (buf.length < 10) return null;
    const upper32 = ((buf[2] << 24) | (buf[3] << 16) | (buf[4] << 8) | buf[5]) >>> 0;
    const lower32 = ((buf[6] << 24) | (buf[7] << 16) | (buf[8] << 8) | buf[9]) >>> 0;
    if (upper32 !== 0 || lower32 > MAX_PROBE_BUFFER) {
      return { opcode, payload: new Uint8Array(0), invalid: true };
    }
    len = lower32;
    offset = 10;
  }

  if (len > MAX_PROBE_BUFFER) {
    return { opcode, payload: new Uint8Array(0), invalid: true };
  }

  const maskOffset = masked ? 4 : 0;
  if (buf.length < offset + maskOffset + len) return null;
  const payload = buf.slice(offset + maskOffset, offset + maskOffset + len);
  if (masked) {
    const mask = buf.subarray(offset, offset + 4);
    for (let i = 0; i < payload.length; i++) {
      payload[i] ^= mask[i % 4];
    }
  }
  return { opcode, payload };
}

function uuidToBytes(uuid: string): Uint8Array {
  const hex = uuid.replace(/-/g, '').toLowerCase();
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function buildVlessProbePacket(uuid: string): Uint8Array {
  const encoder = new TextEncoder();
  const uuidBytes = uuidToBytes(uuid);
  const targetHost = encoder.encode('www.gstatic.com');
  const httpPayload = encoder.encode(
    'GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n'
  );

  const packet = new Uint8Array(1 + 16 + 1 + 1 + 2 + 1 + 1 + targetHost.length + httpPayload.length);
  let pos = 0;
  packet[pos++] = 0; // VLESS v0
  packet.set(uuidBytes, pos);
  pos += 16;
  packet[pos++] = 0; // addons len
  packet[pos++] = 1; // TCP command
  packet[pos++] = 0; // port 80 high
  packet[pos++] = 80; // port 80 low
  packet[pos++] = 2; // domain ATYP
  packet[pos++] = targetHost.length;
  packet.set(targetHost, pos);
  pos += targetHost.length;
  packet.set(httpPayload, pos);
  return packet;
}

function concatUint8(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(a.length + b.length));
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function findHeaderEnd(buf: Uint8Array): number {
  for (let i = 0; i <= buf.length - 4; i++) {
    if (buf[i] === 0x0d && buf[i + 1] === 0x0a && buf[i + 2] === 0x0d && buf[i + 3] === 0x0a) {
      return i + 4;
    }
  }
  return -1;
}

async function loadSafeNodeNetwork() {
  const netSpec = 'node:net';
  const tlsSpec = 'node:tls';
  const dnsSpec = 'node:dns';
  const [netMod, tlsMod, dnsMod] = (await Promise.all([
    import(/* @vite-ignore */ netSpec),
    import(/* @vite-ignore */ tlsSpec),
    import(/* @vite-ignore */ dnsSpec),
  ])) as [typeof import('node:net'), typeof import('node:tls'), typeof import('node:dns')];
  return { netMod, tlsMod, safeLookup: createSafeDnsLookup(dnsMod) };
}

export async function probeTlsHttpRtt(
  address: string,
  port: number,
  sniHost: string
): Promise<{ ok: boolean; latencyMs: number | null; errorCode?: string; errorMsg?: string }> {
  if (isCloudflareEdgeRuntime()) {
    return {
      ok: false,
      latencyMs: null,
      errorCode: 'EEDGE_UNSUPPORTED',
      errorMsg: 'Raw TLS IP probing requires local Node.js runtime',
    };
  }

  if (!isAllowedProbeTarget(address, port) || !isAllowedHostname(sniHost)) {
    return {
      ok: false,
      latencyMs: null,
      errorCode: 'ESSRF_BLOCKED',
      errorMsg: 'Target address or port is outside allowed public Cloudflare ranges',
    };
  }

  let tlsMod: typeof import('node:tls');
  let safeLookup: ReturnType<typeof createSafeDnsLookup>;
  try {
    ({ tlsMod, safeLookup } = await loadSafeNodeNetwork());
  } catch {
    return { ok: false, latencyMs: null, errorMsg: 'Local TLS module unavailable' };
  }

  return await new Promise((resolve) => {
    let settled = false;
    let httpStartAt = 0;
    let socket: import('node:net').Socket | null = null;

    const finish = (ok: boolean, latencyMs: number | null, errorCode?: string, errorMsg?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket?.destroy();
      } catch {
        // ignore
      }
      resolve({ ok, latencyMs, errorCode, errorMsg });
    };

    const timer = setTimeout(() => finish(false, null, 'ETIMEDOUT', 'Connection timeout'), 5000);

    try {
      socket = tlsMod.connect({
        host: address,
        port,
        servername: sniHost,
        rejectUnauthorized: false,
        lookup: safeLookup as unknown as import('node:net').LookupFunction,
        timeout: 4500,
      });
    } catch (err) {
      clearTimeout(timer);
      finish(false, null, 'ERR_TLS_INIT', err instanceof Error ? err.message : 'TLS init failed');
      return;
    }

    socket.on('secureConnect', () => {
      httpStartAt = Date.now();
      socket?.write(`HEAD /cdn-cgi/trace HTTP/1.1\r\nHost: ${sniHost}\r\nConnection: close\r\n\r\n`);
    });
    socket.on('data', () => {
      clearTimeout(timer);
      finish(true, httpStartAt > 0 ? Math.max(1, Date.now() - httpStartAt) : 1);
    });
    socket.on('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      finish(false, null, err.code || 'ERR', err.message);
    });
    socket.on('timeout', () => {
      clearTimeout(timer);
      finish(false, null, 'ETIMEDOUT', 'TCP timeout');
    });
  });
}

export async function testSingleNode(
  target: ProbeTarget,
  host: string,
  uuid: string,
  wsPath = '/'
): Promise<NodeProbeResult> {
  if (isCloudflareEdgeRuntime()) {
    return {
      ...target,
      ok: false,
      latencyMs: null,
      detail: 'Run CFcat locally for raw E2E VLESS probing',
    };
  }

  if (!isAllowedProbeTarget(target.server, target.port) || !isAllowedHostname(host)) {
    return {
      ...target,
      ok: false,
      latencyMs: null,
      detail: 'Target address or port blocked by SSRF policy',
    };
  }

  let netMod: typeof import('node:net');
  let tlsMod: typeof import('node:tls');
  let safeLookup: ReturnType<typeof createSafeDnsLookup>;
  try {
    ({ netMod, tlsMod, safeLookup } = await loadSafeNodeNetwork());
  } catch {
    return { ...target, ok: false, latencyMs: null, detail: 'Node socket runtime unavailable' };
  }

  // Resolve real public IP via DoH if target.server is a hostname currently hijacked by local TUN Fake-IP (198.18.0.0/15)
  let connectHost = target.server;
  if (!isPublicRoutableIp(connectHost)) {
    try {
      const dnsMod = (await import(/* @vite-ignore */ 'node:dns')) as typeof import('node:dns');
      const localRes = await dnsMod.promises.lookup(connectHost);
      if (localRes.address.startsWith('198.18.') || localRes.address.startsWith('198.19.')) {
        const realIp = await resolvePublicIpViaDoh(connectHost);
        if (realIp) connectHost = realIp;
      }
    } catch {
      // let safeLookup handle normally
    }
  }

  return await new Promise<NodeProbeResult>((resolve) => {
    let settled = false;
    let proxyStartAt = 0;
    let socket: import('node:net').Socket | null = null;

    const finish = (ok: boolean, detail: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket?.destroy();
      } catch {
        // ignore
      }
      const rtt = ok && proxyStartAt > 0 ? Math.max(1, Date.now() - proxyStartAt) : null;
      resolve({
        ...target,
        ok,
        mode: ok ? 'direct' : undefined,
        latencyMs: rtt,
        detail,
      });
    };

    let recvBuffer: Uint8Array<ArrayBuffer> = new Uint8Array(new ArrayBuffer(0));
    let wsHandshaked = false;
    const timer = setTimeout(() => finish(false, 'Timeout'), 6500);

    try {
      socket = target.tls
        ? tlsMod.connect({
            host: connectHost,
            port: target.port,
            servername: host,
            rejectUnauthorized: false,
            lookup: safeLookup as unknown as import('node:net').LookupFunction,
            timeout: 5500,
          })
        : netMod.connect({
            host: connectHost,
            port: target.port,
            lookup: safeLookup as unknown as import('node:net').LookupFunction,
            timeout: 5500,
          });
    } catch (err) {
      clearTimeout(timer);
      finish(false, err instanceof Error ? err.message : 'Socket init error');
      return;
    }

    const onConnected = () => {
      const wsKey = btoa(
        Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => String.fromCharCode(b)).join('')
      );
      const cleanPath = wsPath.startsWith('/') ? wsPath : `/${wsPath}`;
      const req = [
        `GET ${cleanPath} HTTP/1.1`,
        `Host: ${host}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${wsKey}`,
        'Sec-WebSocket-Version: 13',
        '',
        '',
      ].join('\r\n');
      socket?.write(req);
    };

    socket.on(target.tls ? 'secureConnect' : 'connect', onConnected);

    socket.on('data', (chunk: Uint8Array) => {
      if (recvBuffer.length + chunk.byteLength > MAX_PROBE_BUFFER) {
        finish(false, 'Probe response exceeded 64 KB buffer limit');
        return;
      }
      recvBuffer = concatUint8(recvBuffer, new Uint8Array(chunk));

      if (!wsHandshaked) {
        const headerEnd = findHeaderEnd(recvBuffer);
        if (headerEnd === -1) return;

        const headerText = new TextDecoder().decode(recvBuffer.slice(0, headerEnd));
        const statusLine = headerText.split('\r\n')[0] || '';
        if (!statusLine.includes('101')) {
          if (statusLine.includes('404')) finish(false, `Path or host not ready (${statusLine})`);
          else if (statusLine.includes('403')) finish(false, `Edge rejected (${statusLine})`);
          else if (statusLine.includes('500')) finish(false, `Worker error (${statusLine})`);
          else finish(false, `WS upgrade rejected (${statusLine})`);
          return;
        }

        wsHandshaked = true;
        recvBuffer = recvBuffer.slice(headerEnd);
        proxyStartAt = Date.now();
        socket?.write(encodeClientBinaryFrame(buildVlessProbePacket(uuid)));
      }

      if (wsHandshaked && recvBuffer.length > 0) {
        const frame = tryDecodeServerFrame(recvBuffer);
        if (!frame) return;

        if (frame.invalid) {
          finish(false, 'Oversized or invalid WebSocket frame');
          return;
        }

        if (frame.opcode === 0x08) {
          finish(false, 'UUID mismatch or rejected');
          return;
        }
        if (frame.opcode === 0x02 && frame.payload.length >= 2) {
          const text = new TextDecoder().decode(frame.payload.slice(2));
          const firstLine = text.split('\r\n')[0] || '';
          if (text.includes('204') || text.includes('HTTP/1.1')) {
            finish(true, `E2E OK (${firstLine || '204 No Content'})`);
          } else {
            finish(true, 'VLESS response received');
          }
        }
      }
    });

    socket.on('end', () => {
      finish(false, wsHandshaked ? 'Connection closed before VLESS reply' : 'Connection closed during handshake');
    });

    socket.on('close', () => {
      finish(false, 'Connection closed');
    });

    socket.on('error', (err: NodeJS.ErrnoException) => {
      if (err.code === 'ECONNRESET' || err.message.includes('ECONNRESET')) {
        finish(false, target.tls ? 'SNI reset (TLS blocked or SSL pending)' : 'Connection reset');
      } else {
        finish(false, err.code || err.message);
      }
    });

    socket.on('timeout', () => {
      finish(false, 'TCP timeout');
    });
  });
}

export async function testNodesWithConcurrency(
  targets: ProbeTarget[],
  host: string,
  uuid: string,
  wsPath = '/',
  concurrency = 5
): Promise<NodeProbeResult[]> {
  const results = new Array<NodeProbeResult>(targets.length);
  let cursor = 0;

  async function worker() {
    while (cursor < targets.length) {
      const idx = cursor++;
      results[idx] = await testSingleNode(targets[idx], host, uuid, wsPath);
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, targets.length) }, () => worker()));

  const okCount = results.filter((r) => r.ok).length;
  const resetOrTimeoutIndices = results
    .map((r, i) =>
      !r.ok && (r.detail.includes('SNI reset') || r.detail.includes('Timeout') || r.detail.includes('timeout'))
        ? i
        : -1
    )
    .filter((i) => i !== -1);

  if (okCount === 0 && resetOrTimeoutIndices.length > 0) {
    const first = targets[resetOrTimeoutIndices[0]];
    const probe = await probeTlsHttpRtt(first.server, first.port, 'cloudflare-ech.com');
    if (probe.ok) {
      results[resetOrTimeoutIndices[0]] = {
        ...first,
        ok: true,
        mode: 'ech',
        latencyMs: probe.latencyMs,
        detail: 'ECH channel reachable (plain SNI restricted locally)',
      };
      const rest = resetOrTimeoutIndices.slice(1);
      let echCursor = 0;
      async function echWorker() {
        while (echCursor < rest.length) {
          const idx = rest[echCursor++];
          const t = targets[idx];
          const r = await probeTlsHttpRtt(t.server, t.port, 'cloudflare-ech.com');
          if (r.ok) {
            results[idx] = {
              ...t,
              ok: true,
              mode: 'ech',
              latencyMs: r.latencyMs,
              detail: 'ECH channel reachable (plain SNI restricted locally)',
            };
          }
        }
      }
      await Promise.all(Array.from({ length: Math.min(concurrency, rest.length) }, () => echWorker()));
    }
  }

  return results;
}
