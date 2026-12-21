import assert from 'node:assert/strict';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  default as edgeWorker,
  checkDestinationFirewall,
  isBlockedDestination,
  matchesAllowedIp,
  parseOutboundProxy,
  parseUdpFrames,
  parseVlessHeader,
} from '../src/edge/worker.ts';
import { apiApp } from '../src/server/app.ts';
import { parseCandidatesText, readTextWithLimit } from '../src/server/screener.ts';
import { testSingleNode, tryDecodeServerFrame } from '../src/server/tester.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const TEST_UUID = '11111111-2222-4333-8444-555555555555';
const WRONG_UUID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const TEST_ADMIN_PASSWORD = 'qa-owner-pass-2026-xyz';
const TEST_ADMIN_PATH = '/ctl-qa9182';
const TEST_WS_PATH = '/ws-secret';
const TEST_SUB_TOKEN = 'subtok-independent-778899';

// ---------------- Network & Packet Helpers ----------------

async function getFreePort(): Promise<number> {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (!addr || typeof addr === 'string') {
        srv.close(() => reject(new Error('Could not determine ephemeral port')));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
  });
}

function uuidToBytes(uuid: string): Uint8Array {
  const hex = uuid.replace(/-/g, '').toLowerCase();
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function ipv4ToBytes(ip: string): Uint8Array {
  return new Uint8Array(ip.split('.').map((n) => Number(n) & 0xff));
}

function ipv6ToBytes(ip: string): Uint8Array {
  const clean = ip.replace(/^\[|\]$/g, '').toLowerCase();
  const halves = clean.split('::');
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  const groups = [...left, ...new Array<string>(missing).fill('0'), ...right];
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    const val = parseInt(groups[i], 16);
    out[i * 2] = (val >> 8) & 0xff;
    out[i * 2 + 1] = val & 0xff;
  }
  return out;
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function buildVlessTcpPacket(
  uuid: string,
  addressType: 1 | 2 | 3,
  address: string,
  port: number,
  payload: string | Uint8Array = ''
): Uint8Array {
  const enc = new TextEncoder();
  const uuidBytes = uuidToBytes(uuid);
  const payloadBytes = typeof payload === 'string' ? enc.encode(payload) : payload;
  let addrPart: Uint8Array;
  if (addressType === 1) {
    addrPart = ipv4ToBytes(address);
  } else if (addressType === 2) {
    const hostBytes = enc.encode(address);
    addrPart = concatBytes(new Uint8Array([hostBytes.length]), hostBytes);
  } else {
    addrPart = ipv6ToBytes(address);
  }
  const head = new Uint8Array(1 + 16 + 1 + 1 + 2 + 1);
  let p = 0;
  head[p++] = 0; // VLESS v0
  head.set(uuidBytes, p);
  p += 16;
  head[p++] = 0; // optLength
  head[p++] = 1; // TCP
  head[p++] = (port >> 8) & 0xff;
  head[p++] = port & 0xff;
  head[p++] = addressType;
  return concatBytes(head, addrPart, payloadBytes);
}

function buildVlessUdpPacket(uuid: string, port: number, host: string, rawUdpPayload: Uint8Array): Uint8Array {
  const enc = new TextEncoder();
  const uuidBytes = uuidToBytes(uuid);
  const hostBytes = enc.encode(host);
  const head = new Uint8Array(1 + 16 + 1 + 1 + 2 + 1 + 1 + hostBytes.length);
  let p = 0;
  head[p++] = 0; // VLESS v0
  head.set(uuidBytes, p);
  p += 16;
  head[p++] = 0; // optLength
  head[p++] = 2; // UDP
  head[p++] = (port >> 8) & 0xff;
  head[p++] = port & 0xff;
  head[p++] = 2; // domain
  head[p++] = hostBytes.length;
  head.set(hostBytes, p);
  return concatBytes(head, rawUdpPayload);
}

function encodeClientBinaryFrame(payload: Uint8Array): Uint8Array {
  const maskKey = new Uint8Array(4);
  crypto.getRandomValues(maskKey);
  let headerLen = 6;
  if (payload.length >= 126 && payload.length <= 65535) headerLen = 8;
  else if (payload.length > 65535) headerLen = 14;

  const frame = new Uint8Array(headerLen + payload.length);
  frame[0] = 0x82; // FIN + binary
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

function decodeServerFrames(buf: Uint8Array): {
  frames: Array<{ opcode: number; payload: Uint8Array }>;
  rest: Uint8Array;
} {
  const frames: Array<{ opcode: number; payload: Uint8Array }> = [];
  let cursor = 0;
  while (cursor + 2 <= buf.length) {
    const opcode = buf[cursor] & 0x0f;
    const masked = (buf[cursor + 1] & 0x80) !== 0;
    let len = buf[cursor + 1] & 0x7f;
    let headerLen = 2;
    if (len === 126) {
      if (cursor + 4 > buf.length) break;
      len = (buf[cursor + 2] << 8) | buf[cursor + 3];
      headerLen = 4;
    } else if (len === 127) {
      if (cursor + 10 > buf.length) break;
      len =
        ((buf[cursor + 6] << 24) >>> 0) +
        (buf[cursor + 7] << 16) +
        (buf[cursor + 8] << 8) +
        buf[cursor + 9];
      headerLen = 10;
    }
    const maskLen = masked ? 4 : 0;
    if (cursor + headerLen + maskLen + len > buf.length) break;
    const payload = buf.slice(cursor + headerLen + maskLen, cursor + headerLen + maskLen + len);
    frames.push({ opcode, payload });
    cursor += headerLen + maskLen + len;
  }
  return { frames, rest: buf.slice(cursor) };
}

function findHeaderEnd(buf: Uint8Array): number {
  for (let i = 0; i <= buf.length - 4; i++) {
    if (buf[i] === 0x0d && buf[i + 1] === 0x0a && buf[i + 2] === 0x0d && buf[i + 3] === 0x0a) {
      return i + 4;
    }
  }
  return -1;
}

interface RawWsResult {
  statusCode: number;
  statusLine: string;
  httpBody: string;
  binaryPayloads: Uint8Array[];
  closedByServer: boolean;
  closeCode: number | null;
  timedOut: boolean;
}

async function rawWsExchange(options: {
  port: number;
  path: string;
  hostHeader?: string;
  extraHeaders?: Record<string, string>;
  sendFrames?: Uint8Array[];
  waitForBinary?: boolean;
  timeoutMs?: number;
}): Promise<RawWsResult> {
  const {
    port,
    path: reqPath,
    hostHeader = `127.0.0.1:${port}`,
    extraHeaders = {},
    sendFrames = [],
    waitForBinary = false,
    timeoutMs = 2500,
  } = options;

  return await new Promise<RawWsResult>((resolve, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port });
    let settled = false;
    let upgraded = false;
    let statusCode = 0;
    let statusLine = '';
    let recvBuf: Uint8Array = new Uint8Array(0);
    let httpBodyBuf: Uint8Array = new Uint8Array(0);
    const binaryPayloads: Uint8Array[] = [];
    let closedByServer = false;
    let closeCode: number | null = null;
    let timedOut = false;

    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      resolve({
        statusCode,
        statusLine,
        httpBody: new TextDecoder().decode(httpBodyBuf),
        binaryPayloads,
        closedByServer,
        closeCode,
        timedOut,
      });
    };

    const timer = setTimeout(() => {
      timedOut = true;
      finish();
    }, timeoutMs);

    socket.on('error', (err) => {
      if (upgraded) {
        closedByServer = true;
        finish();
      } else if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });

    socket.on('connect', () => {
      const wsKey = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('base64');
      const lines = [
        `GET ${reqPath} HTTP/1.1`,
        `Host: ${hostHeader}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${wsKey}`,
        'Sec-WebSocket-Version: 13',
      ];
      for (const [k, v] of Object.entries(extraHeaders)) {
        lines.push(`${k}: ${v}`);
      }
      lines.push('', '');
      socket.write(lines.join('\r\n'));
    });

    socket.on('data', (chunk: Buffer) => {
      recvBuf = concatBytes(recvBuf, new Uint8Array(chunk));

      if (!upgraded) {
        const headerEnd = findHeaderEnd(recvBuf);
        if (headerEnd === -1) return;
        const headerText = new TextDecoder().decode(recvBuf.slice(0, headerEnd));
        statusLine = headerText.split('\r\n')[0] || '';
        const m = statusLine.match(/^HTTP\/\d\.\d\s+(\d{3})/);
        statusCode = m ? Number(m[1]) : 0;
        const remainder = recvBuf.slice(headerEnd);

        if (statusCode !== 101) {
          httpBodyBuf = remainder;
          // Give brief window for full HTTP body or close
          setTimeout(finish, 80);
          return;
        }

        upgraded = true;
        recvBuf = remainder;
        for (const payload of sendFrames) {
          socket.write(encodeClientBinaryFrame(payload));
        }
      }

      if (upgraded && recvBuf.length > 0) {
        const decoded = decodeServerFrames(recvBuf);
        recvBuf = decoded.rest;
        for (const frame of decoded.frames) {
          if (frame.opcode === 0x02) {
            binaryPayloads.push(frame.payload);
            if (waitForBinary) {
              // Give a tiny moment for any immediate follow-up payload bytes
              setTimeout(finish, 120);
            }
          } else if (frame.opcode === 0x08) {
            closedByServer = true;
            if (frame.payload.length >= 2) {
              closeCode = (frame.payload[0] << 8) | frame.payload[1];
            }
            finish();
            return;
          }
        }
      }
    });

    socket.on('close', () => {
      if (upgraded) closedByServer = true;
      finish();
    });
  });
}

// ---------------- Local wrangler dev --local Harness ----------------

interface LocalWranglerHandle {
  port: number;
  baseUrl: string;
  logs: () => string;
  stop: () => Promise<void>;
}

async function startLocalEdgeWorker(initialMeta: Record<string, unknown>): Promise<LocalWranglerHandle> {
  const workerBundle = path.join(ROOT, 'dist', 'edge', '_worker.js');
  assert.ok(
    fs.existsSync(workerBundle),
    'dist/edge/_worker.js must exist before running fault-injection tests (run npm run build:edge)'
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfcat-fi-edge-'));
  const persistDir = path.join(tmpDir, 'state');
  const configPath = path.join(tmpDir, 'wrangler.test.jsonc');

  const wranglerConfig = {
    name: 'cfcat-fi-test',
    main: workerBundle,
    compatibility_date: '2025-11-04',
    kv_namespaces: [
      {
        binding: 'KV',
        id: '00000000000000000000000000000001',
      },
    ],
  };
  fs.writeFileSync(configPath, JSON.stringify(wranglerConfig, null, 2), 'utf8');

  // Seed local KV meta
  execFileSync(
    'wrangler',
    [
      'kv',
      'key',
      'put',
      'meta',
      JSON.stringify(initialMeta),
      '-c',
      configPath,
      '--binding',
      'KV',
      '--local',
      '--persist-to',
      persistDir,
    ],
    { cwd: ROOT, stdio: 'pipe' }
  );

  const port = await getFreePort();
  const inspectorPort = await getFreePort();
  let logBuf = '';

  const proc: ChildProcess = spawn(
    'wrangler',
    [
      'dev',
      '-c',
      configPath,
      '--local',
      '--persist-to',
      persistDir,
      '--ip',
      '127.0.0.1',
      '--port',
      String(port),
      '--inspector-port',
      String(inspectorPort),
      '--show-interactive-dev-session=false',
    ],
    { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] }
  );

  proc.stdout?.on('data', (d: Buffer) => {
    logBuf += d.toString('utf8');
  });
  proc.stderr?.on('data', (d: Buffer) => {
    logBuf += d.toString('utf8');
  });

  const baseUrl = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 25_000;
  let ready = false;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`wrangler dev exited early (${proc.exitCode}):\n${logBuf}`);
    }
    try {
      const resp = await fetch(`${baseUrl}/`, { signal: AbortSignal.timeout(1000) });
      if (resp.status > 0) {
        ready = true;
        break;
      }
    } catch {
      // keep polling
    }
    await new Promise((r) => setTimeout(r, 250));
  }

  const stop = async () => {
    if (proc.exitCode === null) {
      proc.kill('SIGTERM');
      await new Promise<void>((resolve) => {
        const t = setTimeout(() => {
          try {
            proc.kill('SIGKILL');
          } catch {
            // ignore
          }
          resolve();
        }, 2500);
        proc.once('exit', () => {
          clearTimeout(t);
          resolve();
        });
      });
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  };

  if (!ready) {
    await stop();
    throw new Error(`wrangler dev did not become ready on ${baseUrl} within 25s:\n${logBuf}`);
  }

  return {
    port,
    baseUrl,
    logs: () => logBuf,
    stop,
  };
}

// ---------------- 1. Direct Unit Tests of Exported Edge Helpers ----------------

test('Edge pure helpers: parseVlessHeader & parseUdpFrames survive malformed/truncated buffers without throwing RangeError', () => {
  const uuidBytes = uuidToBytes(TEST_UUID);

  // Empty & tiny buffers
  for (const len of [0, 1, 17, 23]) {
    const res = parseVlessHeader(new Uint8Array(len).buffer, TEST_UUID);
    assert.equal(res.hasError, true, `length=${len} must return hasError:true`);
  }

  // optLength=250 on 24-byte packet
  const badOpt = new Uint8Array(24);
  badOpt[0] = 0;
  badOpt.set(uuidBytes, 1);
  badOpt[17] = 250;
  const optRes = parseVlessHeader(badOpt.buffer, TEST_UUID);
  assert.equal(optRes.hasError, true, 'optLength=250 on 24B packet must fail cleanly without RangeError');

  // Domain addressLength=255 on short buffer
  const badDomain = new Uint8Array(26);
  badDomain[0] = 0;
  badDomain.set(uuidBytes, 1);
  badDomain[17] = 0;
  badDomain[18] = 1; // TCP
  badDomain[19] = 0;
  badDomain[20] = 80;
  badDomain[21] = 2; // Domain
  badDomain[22] = 255; // claims 255 bytes
  badDomain.set(new TextEncoder().encode('abc'), 23);
  const domRes = parseVlessHeader(badDomain.buffer, TEST_UUID);
  assert.equal(domRes.hasError, true, 'domain addressLength=255 on short packet must fail cleanly');

  // Truncated IPv6 (atyp=3 with only 6 address bytes instead of 16)
  const truncV6 = new Uint8Array(28);
  truncV6[0] = 0;
  truncV6.set(uuidBytes, 1);
  truncV6[17] = 0;
  truncV6[18] = 1;
  truncV6[19] = 0;
  truncV6[20] = 80;
  truncV6[21] = 3; // IPv6
  const v6Res = parseVlessHeader(truncV6.buffer, TEST_UUID);
  assert.equal(v6Res.hasError, true, 'truncated IPv6 must fail cleanly without RangeError');

  // Truncated IPv4 (atyp=1 with only 2 address bytes instead of 4)
  const truncV4 = new Uint8Array(24);
  truncV4[0] = 0;
  truncV4.set(uuidBytes, 1);
  truncV4[17] = 0;
  truncV4[18] = 1;
  truncV4[19] = 0;
  truncV4[20] = 80;
  truncV4[21] = 1; // IPv4
  const v4Res = parseVlessHeader(truncV4.buffer, TEST_UUID);
  assert.equal(v4Res.hasError, true, 'truncated IPv4 must fail cleanly');

  // Invalid cmd=99
  const badCmd = buildVlessTcpPacket(TEST_UUID, 1, '1.1.1.1', 80);
  badCmd[18] = 99;
  const cmdRes = parseVlessHeader(badCmd.buffer as ArrayBuffer, TEST_UUID);
  assert.equal(cmdRes.hasError, true, 'invalid command 99 must be rejected');

  // Invalid atyp=9
  const badAtyp = buildVlessTcpPacket(TEST_UUID, 1, '1.1.1.1', 80);
  badAtyp[21] = 9;
  const atypRes = parseVlessHeader(badAtyp.buffer as ArrayBuffer, TEST_UUID);
  assert.equal(atypRes.hasError, true, 'invalid addressType 9 must be rejected');

  // Valid TCP packet passes
  const validPkt = buildVlessTcpPacket(TEST_UUID, 2, 'www.gstatic.com', 80, 'GET /generate_204 HTTP/1.1\r\n\r\n');
  const okRes = parseVlessHeader(validPkt.buffer as ArrayBuffer, TEST_UUID);
  assert.equal(okRes.hasError, false);
  if (!okRes.hasError) {
    assert.equal(okRes.addressRemote, 'www.gstatic.com');
    assert.equal(okRes.portRemote, 80);
    assert.equal(okRes.isUDP, false);
  }

  // parseUdpFrames fault injection: zero-length infinite-loop trap, oversized length, truncated 1B
  assert.deepEqual(parseUdpFrames(new Uint8Array([0x00, 0x00])), []);
  assert.deepEqual(parseUdpFrames(new Uint8Array([0x13, 0x88, 1, 2, 3, 4])), []);
  assert.deepEqual(parseUdpFrames(new Uint8Array([0x05])), []);
  const goodUdp = parseUdpFrames(new Uint8Array([0x00, 0x03, 0xaa, 0xbb, 0xcc, 0x00, 0x02, 0xdd, 0xee]));
  assert.equal(goodUdp.length, 2);
  assert.deepEqual(Array.from(goodUdp[0]), [0xaa, 0xbb, 0xcc]);
  assert.deepEqual(Array.from(goodUdp[1]), [0xdd, 0xee]);
});

test('Edge pure helpers: isBlockedDestination, matchesAllowedIp & parseOutboundProxy enforce SSRF, loop, and spam-port firewall', () => {
  // Private / loopback / metadata / CGNAT / multicast IPv4 & IPv6
  const blockedTargets: Array<[string, number]> = [
    ['127.0.0.1', 22],
    ['127.0.0.1', 80],
    ['169.254.169.254', 80],
    ['10.0.0.1', 80],
    ['172.16.0.1', 443],
    ['192.168.1.1', 80],
    ['100.64.0.1', 80],
    ['0.0.0.0', 80],
    ['224.0.0.1', 80],
    ['2130706433', 80], // integer 127.0.0.1 obfuscation
    ['0177.0.0.1', 80], // octal loopback obfuscation
    ['::1', 80],
    ['::', 80],
    ['fc00::1', 443],
    ['fd12::1', 80],
    ['fe80::1', 80],
    ['::ffff:127.0.0.1', 80],
    ['::ffff:7f00:0001', 80],
    ['::ffff:169.254.169.254', 80],
    ['localhost', 80],
    ['api.localhost', 443],
    ['nas.local', 80],
    ['metadata.google.internal', 80],
    // Spam / abuse ports on public destinations
    ['1.1.1.1', 25],
    ['example.com', 465],
    ['example.com', 587],
    ['1.1.1.1', 445],
    ['1.1.1.1', 3389],
  ];

  for (const [host, port] of blockedTargets) {
    assert.equal(isBlockedDestination(host, port), true, `Expected destination ${host}:${port} to be BLOCKED`);
  }

  // Self-loop blocking
  const selfFw = checkDestinationFirewall('my-node.example.com', 443, {
    selfHosts: ['my-node.example.com'],
  });
  assert.equal(selfFw.blocked, true, 'Self-loop host must be blocked');

  // Public valid targets allowed
  assert.equal(isBlockedDestination('www.gstatic.com', 80, { selfHosts: ['my-node.example.com'] }), false);
  assert.equal(isBlockedDestination('1.1.1.1', 443, { selfHosts: ['my-node.example.com'] }), false);
  assert.equal(isBlockedDestination('2606:4700::1', 443, { selfHosts: ['my-node.example.com'] }), false);

  // matchesAllowedIp policy check
  assert.equal(matchesAllowedIp('203.0.113.5', ['203.0.113.0/24']), true);
  assert.equal(matchesAllowedIp('203.0.114.5', ['203.0.113.0/24']), false);
  assert.equal(matchesAllowedIp('2606:4700::1', ['2606:4700::/32']), true);
  assert.equal(matchesAllowedIp('unknown', ['203.0.113.0/24']), false);

  // parseOutboundProxy sanity
  assert.equal(parseOutboundProxy(''), null);
  assert.equal(parseOutboundProxy('file:///etc/passwd'), null);
  assert.ok(parseOutboundProxy('socks5://user:pass@1.2.3.4:1080'));
  assert.ok(parseOutboundProxy('http://1.2.3.4:8080'));
});

// ---------------- 2. Live Edge Worker E2E Fault Injection via wrangler dev --local ----------------

test('Live Edge Worker (dist/edge/_worker.js via wrangler dev --local): anti-abuse, fault injection, firewall & positive control', async (t) => {
  const initialMeta = {
    uuid: TEST_UUID,
    admin_password: TEST_ADMIN_PASSWORD,
    admin_path: TEST_ADMIN_PATH,
    ws_path: TEST_WS_PATH,
    strict_ws_path: true,
    sub_token: TEST_SUB_TOKEN,
    sub_enabled: true,
    tunnel_enabled: true,
    proxy_ip: '',
    outbound_proxy: '',
    node_prefix: 'QAEdge',
    disguise_url: '',
  };

  const edge = await startLocalEdgeWorker(initialMeta);
  t.after(async () => {
    await edge.stop();
  });

  // Canary local TCP server to mathematically prove loopback SSRF never dials out
  let canaryConnections = 0;
  const canaryServer = net.createServer((sock) => {
    canaryConnections += 1;
    sock.write('CANARY_LEAKED\r\n');
    sock.end();
  });
  await new Promise<void>((resolve) => canaryServer.listen(0, '127.0.0.1', resolve));
  const canaryPort = (canaryServer.address() as net.AddressInfo).port;
  t.after(async () => {
    await new Promise<void>((resolve) => canaryServer.close(() => resolve()));
  });

  // (a) Unauthenticated GET /health, /admin, /sub must return decoy/403 without leaking cfcat fingerprint or UUID
  await t.test('unauthenticated /health, /admin, /sub hide fingerprint and UUID', async () => {
    for (const p of ['/health', '/admin', '/sub']) {
      const resp = await fetch(`${edge.baseUrl}${p}`, {
        headers: { 'CF-Connecting-IP': '198.51.100.10' },
      });
      const text = await resp.text();
      assert.equal(text.toLowerCase().includes('cfcat'), false, `GET ${p} must not leak "cfcat" fingerprint`);
      assert.equal(text.toLowerCase().includes(TEST_UUID), false, `GET ${p} must not leak UUID`);
      assert.equal(text.includes(TEST_SUB_TOKEN), false, `GET ${p} must not leak sub_token`);
      if (p === '/health') {
        assert.equal(text.includes('endpoints_count'), false, 'Unauthenticated /health must not expose health JSON');
      }
      if (p === '/admin') {
        assert.equal(
          text.includes('session_token') || text.includes('Admin Password') || text.includes('admin-login'),
          false,
          'GET /admin must return decoy when custom admin_path is configured'
        );
      }
      if (p === '/sub') {
        assert.equal(text.includes('vless://'), false, 'Unauthenticated /sub must not leak VLESS nodes');
      }
    }
  });

  // (b) Custom admin_path works, login issues session token, authenticated /health works
  let sessionToken = '';
  await t.test('custom secret admin_path works while /admin/api is rejected', async () => {
    const decoyApi = await fetch(`${edge.baseUrl}/admin/api`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.11' },
      body: JSON.stringify({ action: 'login', password: TEST_ADMIN_PASSWORD }),
    });
    const decoyText = await decoyApi.text();
    assert.equal(decoyText.includes('session_token'), false, 'POST /admin/api must not authenticate when custom admin_path is set');

    const adminPage = await fetch(`${edge.baseUrl}${TEST_ADMIN_PATH}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.11' },
    });
    assert.equal(adminPage.status, 200);
    const adminHtml = await adminPage.text();
    assert.match(adminHtml, /<html/i);

    const loginResp = await fetch(`${edge.baseUrl}${TEST_ADMIN_PATH}/api`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.11' },
      body: JSON.stringify({ action: 'login', password: TEST_ADMIN_PASSWORD }),
    });
    assert.equal(loginResp.status, 200, 'Valid login at custom admin_path/api must succeed');
    const loginJson = (await loginResp.json()) as { ok: boolean; session_token?: string };
    assert.equal(loginJson.ok, true);
    assert.ok(loginJson.session_token && loginJson.session_token.includes('.'));
    sessionToken = loginJson.session_token!;

    const authHealthBearer = await fetch(`${edge.baseUrl}/health`, {
      headers: { Authorization: `Bearer ${sessionToken}`, 'CF-Connecting-IP': '198.51.100.11' },
    });
    assert.equal(authHealthBearer.status, 200);
    const healthData = (await authHealthBearer.json()) as { ok: boolean };
    assert.equal(healthData.ok, true);

    const authHealthTok = await fetch(`${edge.baseUrl}/health?token=${TEST_SUB_TOKEN}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.11' },
    });
    assert.equal(authHealthTok.status, 200);
  });

  // (c) Independent sub_token works while raw VLESS uuid is rejected
  await t.test('independent sub_token works while raw VLESS uuid is rejected', async () => {
    const rawUuidQuery = await fetch(`${edge.baseUrl}/sub?token=${TEST_UUID}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.12' },
    });
    const rawUuidQueryBody = await rawUuidQuery.text();
    assert.equal(
      rawUuidQuery.status === 200 && rawUuidQueryBody.includes('dmxlc3M6Ly8'),
      false,
      'Raw VLESS uuid must be rejected at /sub?token= when independent sub_token is set'
    );

    const rawUuidPath = await fetch(`${edge.baseUrl}/sub/${TEST_UUID}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.12' },
    });
    const rawUuidPathBody = await rawUuidPath.text();
    assert.equal(
      rawUuidPath.status === 200 && rawUuidPathBody.includes('dmxlc3M6Ly8'),
      false,
      'Raw VLESS uuid must be rejected at /sub/<uuid> when independent sub_token is set'
    );

    const validSub = await fetch(`${edge.baseUrl}/sub?token=${TEST_SUB_TOKEN}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.12' },
    });
    assert.equal(validSub.status, 200);
    const decoded = Buffer.from((await validSub.text()).trim(), 'base64').toString('utf8');
    assert.ok(decoded.includes(`vless://${TEST_UUID}@`), 'Valid sub_token must return base64 VLESS subscription');
  });

  // (d) strict_ws_path rejects WS upgrade on / when ws_path is /ws-secret
  await t.test('strict_ws_path rejects WS upgrades on / when ws_path is /ws-secret', async () => {
    const res = await rawWsExchange({
      port: edge.port,
      path: '/',
      extraHeaders: { 'CF-Connecting-IP': '198.51.100.13' },
      timeoutMs: 1500,
    });
    assert.notEqual(res.statusCode, 101, `WS upgrade on / must be rejected when ws_path=${TEST_WS_PATH}`);
  });

  // (e) Positive control: valid owner UUID + valid ws_path + www.gstatic.com:80/generate_204 -> 101 + HTTP/1.1 204
  await t.test('positive control: valid owner UUID + valid ws_path + www.gstatic.com:80/generate_204 succeeds', async () => {
    const vlessPkt = buildVlessTcpPacket(
      TEST_UUID,
      2,
      'www.gstatic.com',
      80,
      'GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n'
    );
    const res = await rawWsExchange({
      port: edge.port,
      path: TEST_WS_PATH,
      extraHeaders: { 'CF-Connecting-IP': '198.51.100.14' },
      sendFrames: [vlessPkt],
      waitForBinary: true,
      timeoutMs: 8000,
    });
    assert.equal(res.statusCode, 101, `Expected 101 Switching Protocols, got ${res.statusLine}`);
    assert.ok(res.binaryPayloads.length > 0, 'Expected VLESS response binary frame from www.gstatic.com');
    const combined = concatBytes(...res.binaryPayloads);
    assert.equal(combined[0], 0, 'VLESS response version byte must be 0');
    assert.equal(combined[1], 0, 'VLESS response addon length byte must be 0');
    const httpText = new TextDecoder().decode(combined.slice(2));
    assert.ok(
      httpText.includes('HTTP/1.1 204'),
      `Expected HTTP/1.1 204 No Content from www.gstatic.com, got: ${httpText.slice(0, 120)}`
    );
  });

  // (f) Crafted malformed VLESS packets -> zero isolate crashes, clean reject/close
  await t.test('crafted malformed VLESS packets never crash isolate', async () => {
    const uuidBytes = uuidToBytes(TEST_UUID);

    const optOverflow = new Uint8Array(24);
    optOverflow[0] = 0;
    optOverflow.set(uuidBytes, 1);
    optOverflow[17] = 250;

    const domainOverflow = new Uint8Array(26);
    domainOverflow[0] = 0;
    domainOverflow.set(uuidBytes, 1);
    domainOverflow[17] = 0;
    domainOverflow[18] = 1;
    domainOverflow[19] = 0;
    domainOverflow[20] = 80;
    domainOverflow[21] = 2;
    domainOverflow[22] = 255;
    domainOverflow.set(new TextEncoder().encode('abc'), 23);

    const truncV6 = new Uint8Array(28);
    truncV6[0] = 0;
    truncV6.set(uuidBytes, 1);
    truncV6[17] = 0;
    truncV6[18] = 1;
    truncV6[19] = 0;
    truncV6[20] = 80;
    truncV6[21] = 3;

    const invalidCmd = buildVlessTcpPacket(TEST_UUID, 1, '1.1.1.1', 80);
    invalidCmd[18] = 99;

    const invalidAtyp = buildVlessTcpPacket(TEST_UUID, 1, '1.1.1.1', 80);
    invalidAtyp[21] = 9;

    const malformedCases: Array<[string, Uint8Array]> = [
      ['optLength=250 on 24B', optOverflow],
      ['domain addressLength=255', domainOverflow],
      ['truncated IPv6', truncV6],
      ['invalid cmd 99', invalidCmd],
      ['invalid atyp 9', invalidAtyp],
    ];

    for (const [label, pkt] of malformedCases) {
      const res = await rawWsExchange({
        port: edge.port,
        path: TEST_WS_PATH,
        extraHeaders: { 'CF-Connecting-IP': '198.51.100.15' },
        sendFrames: [pkt],
        timeoutMs: 1500,
      });
      assert.equal(res.statusCode, 101, `${label}: WS upgrade on valid path should open before VLESS parsing`);
      assert.equal(res.binaryPayloads.length, 0, `${label}: malformed packet must not return tunnel data`);
      assert.equal(res.closedByServer, true, `${label}: malformed VLESS packet must cleanly close WS`);
    }

    // Verify isolate stayed alive with zero RangeError crashes
    const logs = edge.logs();
    assert.equal(logs.includes('RangeError'), false, `Worker logs must not contain RangeError:\n${logs}`);
    const alive = await fetch(`${edge.baseUrl}/health?token=${TEST_SUB_TOKEN}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.15' },
    });
    assert.equal(alive.status, 200, 'Worker isolate must remain healthy after malformed VLESS packets');
  });

  // (g) Crafted malformed UDP frames (udpPacketLength=0 infinite-loop trap, oversized length > buffer)
  await t.test('crafted malformed UDP frames (zero-length loop trap & oversized length) do not hang or crash', async () => {
    const zeroLenTrap = buildVlessUdpPacket(TEST_UUID, 53, '1.1.1.1', new Uint8Array([0x00, 0x00]));
    const oversizedUdp = buildVlessUdpPacket(
      TEST_UUID,
      53,
      '1.1.1.1',
      new Uint8Array([0x13, 0x88, 0xde, 0xad, 0xbe, 0xef])
    );
    const truncatedLen = buildVlessUdpPacket(TEST_UUID, 53, '1.1.1.1', new Uint8Array([0x05]));

    for (const [label, pkt] of [
      ['udpPacketLength=0', zeroLenTrap],
      ['oversized udpPacketLength=5000', oversizedUdp],
      ['truncated 1-byte UDP header', truncatedLen],
    ] as Array<[string, Uint8Array]>) {
      const start = Date.now();
      const res = await rawWsExchange({
        port: edge.port,
        path: TEST_WS_PATH,
        extraHeaders: { 'CF-Connecting-IP': '198.51.100.16' },
        sendFrames: [pkt],
        timeoutMs: 1000,
      });
      assert.equal(res.statusCode, 101);
      assert.equal(res.binaryPayloads.length, 0, `${label}: malformed UDP frame must not produce DNS response`);
      assert.ok(Date.now() - start < 2500, `${label}: must not hang event loop`);
    }

    // Immediate health check proves event loop is NOT wedged in an infinite loop
    const alive = await fetch(`${edge.baseUrl}/health?token=${TEST_SUB_TOKEN}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.16' },
      signal: AbortSignal.timeout(2000),
    });
    assert.equal(alive.status, 200, 'Worker must respond immediately after malformed UDP frames (no infinite loop)');
  });

  // (h) Destination SSRF / loop / spam-port firewall over live WebSocket
  await t.test('destination SSRF, loopback canary, IPv6 ::1, SMTP port 25, and self-loop host are all blocked', async () => {
    const blockedCases: Array<{
      label: string;
      atyp: 1 | 2 | 3;
      host: string;
      port: number;
      reqHost?: string;
    }> = [
      { label: '127.0.0.1:22', atyp: 1, host: '127.0.0.1', port: 22 },
      { label: `127.0.0.1:${canaryPort} (live canary)`, atyp: 1, host: '127.0.0.1', port: canaryPort },
      { label: '169.254.169.254:80', atyp: 1, host: '169.254.169.254', port: 80 },
      { label: '10.0.0.1:80', atyp: 1, host: '10.0.0.1', port: 80 },
      { label: '::1:80', atyp: 3, host: '::1', port: 80 },
      { label: 'SMTP port 25 (1.1.1.1:25)', atyp: 1, host: '1.1.1.1', port: 25 },
      { label: 'SMTP port 25 (www.gstatic.com:25)', atyp: 2, host: 'www.gstatic.com', port: 25 },
      {
        label: 'self-loop host',
        atyp: 2,
        host: 'self-loop.cfcat.test',
        port: 80,
        reqHost: 'self-loop.cfcat.test',
      },
    ];

    for (const c of blockedCases) {
      const pkt = buildVlessTcpPacket(
        TEST_UUID,
        c.atyp,
        c.host,
        c.port,
        `GET / HTTP/1.1\r\nHost: ${c.host}\r\nConnection: close\r\n\r\n`
      );
      const res = await rawWsExchange({
        port: edge.port,
        path: TEST_WS_PATH,
        hostHeader: c.reqHost || `127.0.0.1:${edge.port}`,
        extraHeaders: { 'CF-Connecting-IP': '198.51.100.17' },
        sendFrames: [pkt],
        timeoutMs: 1800,
      });
      assert.equal(res.binaryPayloads.length, 0, `${c.label}: blocked destination must return ZERO data`);
      assert.equal(res.closedByServer, true, `${c.label}: blocked destination must close WebSocket cleanly`);
    }

    assert.equal(canaryConnections, 0, 'Loopback canary server must receive ZERO TCP connections');
  });

  // (i) sub_enabled: false and tunnel_enabled: false kill-switches via live KV hot-update
  await t.test('sub_enabled: false blocks /sub and tunnel_enabled: false blocks WS upgrades', async () => {
    const disableResp = await fetch(`${edge.baseUrl}${TEST_ADMIN_PATH}/api`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
        'CF-Connecting-IP': '198.51.100.18',
      },
      body: JSON.stringify({
        action: 'save',
        sub_enabled: false,
        tunnel_enabled: false,
      }),
    });
    assert.equal(disableResp.status, 200, 'Admin save toggling kill-switches must succeed');

    const blockedSub = await fetch(`${edge.baseUrl}/sub?token=${TEST_SUB_TOKEN}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.18' },
    });
    const blockedSubText = await blockedSub.text();
    assert.equal(
      blockedSub.status === 200 && blockedSubText.includes('dmxlc3M6Ly8'),
      false,
      '/sub must be blocked when sub_enabled=false'
    );

    const blockedWs = await rawWsExchange({
      port: edge.port,
      path: TEST_WS_PATH,
      extraHeaders: { 'CF-Connecting-IP': '198.51.100.18' },
      timeoutMs: 1500,
    });
    assert.notEqual(blockedWs.statusCode, 101, 'WS upgrade on valid ws_path must be blocked when tunnel_enabled=false');

    // Re-enable tunnel & sub for remaining strike test
    const restoreResp = await fetch(`${edge.baseUrl}${TEST_ADMIN_PATH}/api`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
        'CF-Connecting-IP': '198.51.100.18',
      },
      body: JSON.stringify({
        action: 'save',
        sub_enabled: true,
        tunnel_enabled: true,
      }),
    });
    assert.equal(restoreResp.status, 200);
  });

  // (i2) owner_policy (allowed_countries & allowed_ips), disguise_url SSRF reject, and malformed early-data
  await t.test('owner_policy (allowed_countries / allowed_ips), disguise_url SSRF guard, and malformed early-data', async () => {
    // Disguise URL pointing to private/metadata host must be rejected with 400
    for (const badDisguise of ['http://169.254.169.254/', 'https://127.0.0.1/', 'https://localhost/']) {
      const badResp = await fetch(`${edge.baseUrl}${TEST_ADMIN_PATH}/api`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionToken}`,
          'CF-Connecting-IP': '198.51.100.19',
        },
        body: JSON.stringify({ action: 'save', disguise_url: badDisguise }),
      });
      assert.equal(badResp.status, 400, `Disguise URL "${badDisguise}" must be rejected with 400`);
    }

    // Malformed base64 early-data header must not crash isolate
    const badEarly = await rawWsExchange({
      port: edge.port,
      path: TEST_WS_PATH,
      extraHeaders: {
        'CF-Connecting-IP': '198.51.100.19',
        'Sec-WebSocket-Protocol': '!!!not-valid-base64!!!',
      },
      timeoutMs: 1200,
    });
    assert.equal(badEarly.binaryPayloads.length, 0);

    // Enable owner_policy allowed_ips check live
    const setIpPolicy = await fetch(`${edge.baseUrl}${TEST_ADMIN_PATH}/api`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
        'CF-Connecting-IP': '198.51.100.19',
      },
      body: JSON.stringify({
        action: 'save',
        allowed_countries: [],
        allowed_ips: ['198.51.100.20'],
      }),
    });
    assert.equal(setIpPolicy.status, 200);

    // Wrong IP rejected with 403 on WS and /sub
    const wrongIpWs = await rawWsExchange({
      port: edge.port,
      path: TEST_WS_PATH,
      extraHeaders: { 'CF-Connecting-IP': '198.51.100.99' },
      timeoutMs: 1200,
    });
    assert.equal(wrongIpWs.statusCode, 403, 'Disallowed CF-Connecting-IP must be rejected on WS');

    const wrongIpSub = await fetch(`${edge.baseUrl}/sub?token=${TEST_SUB_TOKEN}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.99' },
    });
    assert.equal(wrongIpSub.status, 403, 'Disallowed CF-Connecting-IP must be rejected on /sub');

    // Matching IP allowed on /sub
    const allowedIpSub = await fetch(`${edge.baseUrl}/sub?token=${TEST_SUB_TOKEN}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.20' },
    });
    assert.equal(allowedIpSub.status, 200, 'Allowed CF-Connecting-IP must pass /sub');

    // Enable owner_policy allowed_countries (AQ never matches local workerd cf.country)
    const setCountryPolicy = await fetch(`${edge.baseUrl}${TEST_ADMIN_PATH}/api`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
        'CF-Connecting-IP': '198.51.100.19',
      },
      body: JSON.stringify({
        action: 'save',
        allowed_countries: ['AQ'],
        allowed_ips: [],
      }),
    });
    assert.equal(setCountryPolicy.status, 200);

    const wrongCountrySub = await fetch(`${edge.baseUrl}/sub?token=${TEST_SUB_TOKEN}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.20', 'CF-IPCountry': 'US' },
    });
    assert.equal(wrongCountrySub.status, 403, 'Disallowed country must be rejected on /sub');

    const wrongCountryWs = await rawWsExchange({
      port: edge.port,
      path: TEST_WS_PATH,
      extraHeaders: { 'CF-Connecting-IP': '198.51.100.20', 'CF-IPCountry': 'US' },
      timeoutMs: 1200,
    });
    assert.equal(wrongCountryWs.statusCode, 403, 'Disallowed country must be rejected on WS');

    // Deterministic unit check of request.cf.country allow/deny via edgeWorker.fetch
    const mockEnv = {
      UUID: TEST_UUID,
      SUB_TOKEN: TEST_SUB_TOKEN,
      SUB_ENABLED: 'true',
      ALLOWED_COUNTRIES: 'JP',
    };
    const reqJp = new Request(`https://owner-policy.example/sub?token=${TEST_SUB_TOKEN}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.21', 'CF-IPCountry': 'JP' },
    });
    Object.defineProperty(reqJp, 'cf', { value: { country: 'JP' } });
    const respJp = await edgeWorker.fetch(reqJp, mockEnv);
    assert.equal(respJp.status, 200, 'Matching request.cf.country=JP must pass allowed_countries=["JP"]');

    const reqUs = new Request(`https://owner-policy.example/sub?token=${TEST_SUB_TOKEN}`, {
      headers: { 'CF-Connecting-IP': '198.51.100.21', 'CF-IPCountry': 'US' },
    });
    Object.defineProperty(reqUs, 'cf', { value: { country: 'US' } });
    const respUs = await edgeWorker.fetch(reqUs, mockEnv);
    assert.equal(respUs.status, 403, 'Mismatched request.cf.country=US must fail allowed_countries=["JP"]');

    // Clear owner_policy before remaining strike tests
    const clearPolicy = await fetch(`${edge.baseUrl}${TEST_ADMIN_PATH}/api`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${sessionToken}`,
        'CF-Connecting-IP': '198.51.100.19',
      },
      body: JSON.stringify({
        action: 'save',
        allowed_countries: [],
        allowed_ips: [],
      }),
    });
    assert.equal(clearPolicy.status, 200);
  });

  // (j) 6 wrong admin login passwords trigger brute-force lockout (429)
  await t.test('6 wrong admin login passwords trigger brute-force lockout (HTTP 429)', async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const resp = await fetch(`${edge.baseUrl}${TEST_ADMIN_PATH}/api`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'CF-Connecting-IP': '198.51.100.51',
        },
        body: JSON.stringify({ action: 'login', password: `wrong-pass-${i}` }),
      });
      statuses.push(resp.status);
    }
    assert.equal(
      statuses[statuses.length - 1],
      429,
      `6th failed login must trigger HTTP 429 lockout; observed statuses: [${statuses.join(', ')}]`
    );

    // Locked-out IP must remain locked even with correct password
    const afterLock = await fetch(`${edge.baseUrl}${TEST_ADMIN_PATH}/api`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'CF-Connecting-IP': '198.51.100.51',
      },
      body: JSON.stringify({ action: 'login', password: TEST_ADMIN_PASSWORD }),
    });
    assert.equal(afterLock.status, 429, 'Locked-out IP must still receive 429 even with correct password');
  });

  // (k) 6 invalid-UUID WS attempts trigger per-IP strike block
  await t.test('6 invalid-UUID WS attempts trigger per-IP strike block', async () => {
    const badUuidPkt = buildVlessTcpPacket(
      WRONG_UUID,
      2,
      'www.gstatic.com',
      80,
      'GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n'
    );
    const upgradeStatuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      const res = await rawWsExchange({
        port: edge.port,
        path: TEST_WS_PATH,
        extraHeaders: { 'CF-Connecting-IP': '198.51.100.52' },
        sendFrames: [badUuidPkt],
        timeoutMs: 1200,
      });
      upgradeStatuses.push(res.statusCode);
      // Small delay so async readableStream write registers strike before next attempt
      await new Promise((r) => setTimeout(r, 80));
    }
    assert.notEqual(
      upgradeStatuses[5],
      101,
      `6th WS attempt after 5 invalid-UUID strikes must be blocked pre-upgrade; observed statuses: [${upgradeStatuses.join(', ')}]`
    );
  });
});

// ---------------- 3. Local 8787 Studio Private-Only & Fault-Injection Tests ----------------

test('Local Studio API (Hono apiApp.fetch): DNS-rebinding, cross-site Sec-Fetch-Site, cross-origin, 413 payload cap, malformed JSON, Global API key & SSRF', async () => {
  // Valid loopback Host passes
  const okHealth = await apiApp.fetch(
    new Request('http://127.0.0.1:8787/api/health', {
      headers: { Host: '127.0.0.1:8787' },
    })
  );
  assert.equal(okHealth.status, 200);

  // DNS-Rebinding Host: evil.com:8787 -> 403
  const rebindGet = await apiApp.fetch(
    new Request('http://127.0.0.1:8787/api/health', {
      headers: { Host: 'evil.com:8787' },
    })
  );
  assert.equal(rebindGet.status, 403, 'DNS-Rebinding Host: evil.com:8787 must return HTTP 403');

  const rebindStatus = await apiApp.fetch(
    new Request('http://127.0.0.1:8787/api/wrangler/status', {
      headers: { Host: 'attacker.example:8787' },
    })
  );
  assert.equal(rebindStatus.status, 403, 'DNS-Rebinding Host on /api/wrangler/status must return HTTP 403');

  // Cross-site Sec-Fetch-Site: cross-site on GET /api/wrangler/status -> 403
  const crossSiteGet = await apiApp.fetch(
    new Request('http://127.0.0.1:8787/api/wrangler/status', {
      headers: {
        Host: '127.0.0.1:8787',
        'Sec-Fetch-Site': 'cross-site',
      },
    })
  );
  assert.equal(crossSiteGet.status, 403, 'Sec-Fetch-Site: cross-site on GET /api/wrangler/status must return 403');

  // Cross-site Sec-Fetch-Site: cross-site on POST /api/quick-sub -> 403
  const crossSitePost = await apiApp.fetch(
    new Request('http://127.0.0.1:8787/api/quick-sub', {
      method: 'POST',
      headers: {
        Host: '127.0.0.1:8787',
        'Content-Type': 'application/json',
        'Sec-Fetch-Site': 'cross-site',
      },
      body: JSON.stringify({ host: 'example.com', uuid: TEST_UUID }),
    })
  );
  assert.equal(crossSitePost.status, 403, 'Sec-Fetch-Site: cross-site on POST /api/quick-sub must return 403');

  // Cross-origin Origin: https://evil.com POST -> 403
  const crossOriginPost = await apiApp.fetch(
    new Request('http://127.0.0.1:8787/api/quick-sub', {
      method: 'POST',
      headers: {
        Host: '127.0.0.1:8787',
        Origin: 'https://evil.com',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ host: 'example.com', uuid: TEST_UUID }),
    })
  );
  assert.equal(crossOriginPost.status, 403, 'Cross-origin Origin: https://evil.com POST must return 403');

  // Oversized POST body (300 KB > 256 KB limit) -> 413
  const bigBody = JSON.stringify({
    host: 'example.com',
    uuid: TEST_UUID,
    endpointsText: '1.1.1.1:443#x\n'.repeat(25_000), // ~350 KB
  });
  assert.ok(Buffer.byteLength(bigBody, 'utf8') > 300_000);
  const oversizedPost = await apiApp.fetch(
    new Request('http://127.0.0.1:8787/api/quick-sub', {
      method: 'POST',
      headers: {
        Host: '127.0.0.1:8787',
        'Content-Type': 'application/json',
      },
      body: bigBody,
    })
  );
  assert.equal(oversizedPost.status, 413, '300 KB POST body must return HTTP 413 Payload Too Large');

  // Malformed JSON body -> 400 (no stack trace leak)
  const badJsonPost = await apiApp.fetch(
    new Request('http://127.0.0.1:8787/api/quick-sub', {
      method: 'POST',
      headers: {
        Host: '127.0.0.1:8787',
        'Content-Type': 'application/json',
      },
      body: '{"host": "broken',
    })
  );
  assert.equal(badJsonPost.status, 400, 'Malformed JSON body must return HTTP 400');
  const badJsonText = await badJsonPost.text();
  assert.equal(badJsonText.includes('at '), false, 'Error response must not leak stack trace');

  // Global API Key (37 hex chars) -> rejected cleanly without echoing key
  const fakeGlobalKey = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345';
  assert.equal(fakeGlobalKey.length, 37);
  const globalKeyResp = await apiApp.fetch(
    new Request('http://127.0.0.1:8787/api/verify-token', {
      method: 'POST',
      headers: {
        Host: '127.0.0.1:8787',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ token: fakeGlobalKey }),
    })
  );
  assert.ok(globalKeyResp.status >= 400 && globalKeyResp.status < 500, 'Global API Key must be rejected with 4xx');
  const globalKeyText = await globalKeyResp.text();
  assert.equal(globalKeyText.includes(fakeGlobalKey), false, 'Error response must never echo submitted token');

  // SSRF probe targets -> rejected cleanly
  for (const badHost of ['127.0.0.1', 'localhost', '169.254.169.254', 'metadata.internal']) {
    const ssrfProbe = await apiApp.fetch(
      new Request('http://127.0.0.1:8787/api/probe-nodes', {
        method: 'POST',
        headers: {
          Host: '127.0.0.1:8787',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          host: badHost,
          uuid: TEST_UUID,
          nodes: [{ server: badHost, port: 443, tls: true }],
        }),
      })
    );
    assert.equal(ssrfProbe.status, 400, `SSRF probe host "${badHost}" must return HTTP 400`);
  }

  // Direct tester.ts SSRF probe target check
  const directSsrf = await testSingleNode(
    { label: 'ssrf-meta', server: '169.254.169.254', port: 80, tls: false },
    'example.com',
    TEST_UUID
  );
  assert.equal(directSsrf.ok, false);
  assert.match(directSsrf.detail, /SSRF|blocked/i);

  // Screener huge input capping (> 128 KB) does not hang/crash
  const hugeCandidates = '1.1.1.1:443#a\n'.repeat(20_000); // ~280 KB
  const parsedHuge = parseCandidatesText(hugeCandidates);
  assert.ok(parsedHuge.length <= 2000, 'parseCandidatesText must safely cap large inputs');

  // Streaming POST body > 256 KB WITHOUT Content-Length header must return 413 and cancel stream early
  let chunksPulled = 0;
  let streamCancelled = false;
  const chunk32k = new Uint8Array(32 * 1024).fill(0x61); // 'a'
  const streamingBody = new ReadableStream<Uint8Array>({
    pull(controller) {
      chunksPulled += 1;
      if (chunksPulled > 40) {
        controller.close();
        return;
      }
      controller.enqueue(chunk32k);
    },
    cancel() {
      streamCancelled = true;
    },
  });
  const chunkedReq = new Request('http://127.0.0.1:8787/api/quick-sub', {
    method: 'POST',
    headers: {
      Host: '127.0.0.1:8787',
      'Content-Type': 'application/json',
    },
    body: streamingBody,
    // @ts-expect-error Node fetch requires duplex: 'half' for ReadableStream request bodies
    duplex: 'half',
  });
  const streamedOversized = await apiApp.fetch(chunkedReq);
  assert.equal(streamedOversized.status, 413, 'Streaming chunked POST > 256 KB must return 413');
  assert.equal(streamCancelled, true, 'Streaming 413 guard must cancel oversized ReadableStream early');
  assert.ok(chunksPulled <= 12, `Expected early stream cancel, but pulled ${chunksPulled} chunks`);

  // tester.ts tryDecodeServerFrame rejects 64-bit extended frames with non-zero upper32 or len > 65536
  const badUpper64 = new Uint8Array([0x82, 127, 0, 0, 0, 1, 0, 0, 0, 10]);
  assert.equal(tryDecodeServerFrame(badUpper64)?.invalid, true, '64-bit frame with non-zero upper 32 bits must be rejected');
  const badOver64k = new Uint8Array([0x82, 127, 0, 0, 0, 0, 0, 1, 0, 1]);
  assert.equal(tryDecodeServerFrame(badOver64k)?.invalid, true, '64-bit frame > 65536 bytes must be rejected');

  // screener.ts readTextWithLimit cancels oversized stream immediately
  let feedCancelled = false;
  let feedChunks = 0;
  const hugeFeedResp = new Response(
    new ReadableStream<Uint8Array>({
      pull(controller) {
        feedChunks += 1;
        if (feedChunks > 100) {
          controller.close();
          return;
        }
        controller.enqueue(new Uint8Array(1024).fill(0x78));
      },
      cancel() {
        feedCancelled = true;
      },
    })
  );
  const limitedText = await readTextWithLimit(hugeFeedResp, 2048);
  assert.equal(limitedText.length, 2048);
  assert.equal(feedCancelled, true, 'readTextWithLimit must cancel oversized upstream body');
  assert.ok(feedChunks <= 4, `readTextWithLimit pulled too many chunks (${feedChunks})`);
});

test('Local Studio bind guard: HOST=0.0.0.0 node dist/server.mjs (without CFCAT_ALLOW_NON_LOOPBACK=1) refuses public bind', async () => {
  const serverMjs = path.join(ROOT, 'dist', 'server.mjs');
  const useBuilt = fs.existsSync(serverMjs);
  const cmd = useBuilt ? process.execPath : process.execPath;
  const args = useBuilt ? [serverMjs] : ['--import', 'tsx', path.join(ROOT, 'src', 'server', 'dev.ts')];

  const port = await getFreePort();
  const result = await new Promise<{ code: number | null; output: string }>((resolve) => {
    const env: NodeJS.ProcessEnv = { ...process.env, HOST: '0.0.0.0', PORT: String(port) };
    delete env.CFCAT_ALLOW_NON_LOOPBACK;
    const child = spawn(cmd, args, { cwd: ROOT, env, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    child.stdout?.on('data', (d: Buffer) => {
      out += d.toString('utf8');
    });
    child.stderr?.on('data', (d: Buffer) => {
      out += d.toString('utf8');
    });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      resolve({ code: 0, output: `TIMEOUT_SERVER_BOUND_PUBLICLY\n${out}` });
    }, 4000);
    child.once('exit', (code) => {
      clearTimeout(timer);
      resolve({ code, output: out });
    });
  });

  assert.notEqual(
    result.code,
    0,
    `HOST=0.0.0.0 without CFCAT_ALLOW_NON_LOOPBACK=1 MUST exit non-zero! Output:\n${result.output}`
  );
  assert.equal(
    result.output.includes('TIMEOUT_SERVER_BOUND_PUBLICLY'),
    false,
    `Server bound to 0.0.0.0 instead of refusing!\n${result.output}`
  );
});

// ---------------- 4. Open-Source Hygiene & Showcase Quality Verification ----------------

function collectFiles(targetPath: string): string[] {
  if (!fs.existsSync(targetPath)) return [];
  const stat = fs.statSync(targetPath);
  if (stat.isFile()) return [targetPath];
  const out: string[] = [];
  for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'generated') continue;
    const full = path.join(targetPath, entry.name);
    if (entry.isDirectory()) out.push(...collectFiles(full));
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

test('Open-source hygiene: zero leaked credentials, real account/KV IDs, unreplaced placeholders, or private keys in repo files', () => {
  const targets = [
    path.join(ROOT, 'src'),
    path.join(ROOT, 'site'),
    path.join(ROOT, 'README.md'),
    path.join(ROOT, 'wrangler.edge.example.jsonc'),
    path.join(ROOT, 'wrangler.site.jsonc'),
  ];

  const genericForbidden: Array<{ label: string; regex: RegExp }> = [
    { label: 'unreplaced-github-placeholder', regex: /<your-username>\/cfcat/i },
    { label: 'pem-private-key', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
    { label: 'cloudflare-scoped-token', regex: /\bcf[a-z]{2}_[A-Za-z0-9_-]{24,}\b/ },
    { label: 'cloudflare-global-api-key', regex: /["'=: ]\s*[a-f0-9]{37}\b/i },
  ];

  // Optional local/CI extra patterns via env var (never hardcoded in public source)
  const extraRaw = (process.env.CFCAT_FORBIDDEN_PATTERNS || '').trim();
  if (extraRaw) {
    for (const token of extraRaw.split(',').map((s) => s.trim()).filter(Boolean)) {
      const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      genericForbidden.push({ label: `env-pattern:${token}`, regex: new RegExp(escaped, 'i') });
    }
  }

  const violations: string[] = [];
  for (const t of targets) {
    for (const file of collectFiles(t)) {
      const rel = path.relative(ROOT, file);
      const content = fs.readFileSync(file, 'utf8');
      for (const pat of genericForbidden) {
        if (pat.regex.test(content)) {
          violations.push(`${rel}: matched forbidden ${pat.label}`);
        }
      }
      // Flag any non-placeholder 32-hex Cloudflare Account/KV IDs in wrangler config templates
      if (rel.endsWith('.jsonc')) {
        const hex32Matches = content.match(/"[0-9a-f]{32}"/gi) || [];
        for (const h of hex32Matches) {
          const clean = h.slice(1, -1).toLowerCase();
          if (!/^(?:0+|1+|a+|f+|0{31}1)$/.test(clean)) {
            violations.push(`${rel}: real 32-hex Cloudflare ID literal ${h}`);
          }
        }
      }
      // Flag any non-placeholder real UUID v4 literals in public docs/site/config
      if (rel === 'README.md' || rel.startsWith('site/') || rel.endsWith('.jsonc')) {
        const uuidMatches = content.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi) || [];
        for (const u of uuidMatches) {
          const lower = u.toLowerCase();
          const isSynthetic =
            /^(0+|1+|a+|f+|11111111|00000000|12345678|xxxxxxxx)/.test(lower) ||
            lower === '11111111-2222-4333-8444-555555555555';
          if (!isSynthetic) {
            violations.push(`${rel}: suspicious non-placeholder UUID literal "${u}"`);
          }
        }
      }
    }
  }

  assert.deepEqual(violations, [], `Open-source hygiene violations found:\n${violations.join('\n')}`);
});

test('Showcase static quality: site/public HTML/CSS/JS is monochrome, has zero em-dashes, zero transition:all, and valid internal links', () => {
  const siteDir = path.join(ROOT, 'site', 'public');
  const htmlPath = path.join(siteDir, 'index.html');
  const cssPath = path.join(siteDir, 'styles.css');
  const jsPath = path.join(siteDir, 'app.js');
  const siteConfigPath = path.join(ROOT, 'wrangler.site.jsonc');

  assert.ok(fs.existsSync(htmlPath), 'site/public/index.html must exist');
  assert.ok(fs.existsSync(cssPath), 'site/public/styles.css must exist');
  assert.ok(fs.existsSync(jsPath), 'site/public/app.js must exist');
  assert.ok(fs.existsSync(siteConfigPath), 'wrangler.site.jsonc must exist');

  const html = fs.readFileSync(htmlPath, 'utf8');
  const css = fs.readFileSync(cssPath, 'utf8');
  const js = fs.readFileSync(jsPath, 'utf8');

  const forbiddenBlueRe = /(?:#0047ab|#003580|#0f172a|#1e3a8a|#1d4ed8|#2563eb|#3b82f6|#60a5fa|rgba?\(\s*0\s*,\s*71\s*,\s*171\b|rgba?\(\s*15\s*,\s*23\s*,\s*42\b)/i;

  for (const [name, content] of [
    ['site/public/index.html', html],
    ['site/public/styles.css', css],
    ['site/public/app.js', js],
  ] as const) {
    assert.equal(content.includes('\u2014'), false, `${name} must contain ZERO em-dashes`);
    assert.equal(content.includes(' \u2013 '), false, `${name} must contain ZERO spaced en-dashes`);
    const blueHit = content.match(forbiddenBlueRe);
    assert.equal(blueHit, null, `${name} must be strictly monochrome (found blue color "${blueHit?.[0]}")`);
  }

  assert.equal(/transition\s*:\s*all\b/i.test(css), false, 'site/public/styles.css must NOT use transition: all');
  assert.equal(/transition\s*:\s*all\b/i.test(html), false, 'site/public/index.html must NOT use transition: all');

  // Verify all hash anchor links (#section-id) point to real ids in index.html
  const idSet = new Set<string>();
  for (const m of html.matchAll(/\bid="([^"]+)"/g)) {
    idSet.add(m[1]);
  }
  const missingAnchors: string[] = [];
  for (const m of html.matchAll(/\bhref="#([^"]+)"/g)) {
    const targetId = m[1];
    if (!idSet.has(targetId)) {
      missingAnchors.push(`#${targetId}`);
    }
  }
  assert.deepEqual(missingAnchors, [], `Broken hash links in site/public/index.html: ${missingAnchors.join(', ')}`);

  // Verify relative CSS/JS asset references exist
  for (const m of html.matchAll(/(?:href|src)="(\.?\/?[^":#?]+\.(?:css|js|svg|png|ico))"/g)) {
    const assetRel = m[1].replace(/^\.?\//, '');
    assert.ok(
      fs.existsSync(path.join(siteDir, assetRel)),
      `Referenced asset "${m[1]}" missing from site/public/`
    );
  }
});
