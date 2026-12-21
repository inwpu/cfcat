import assert from 'node:assert/strict';
import test from 'node:test';
import { parseEndpointsText } from '../src/shared/endpoints.ts';
import {
  buildClashYaml,
  buildSingboxJson,
  buildSubscriptionBundle,
  decodeStatelessSub,
  encodeStatelessSub,
} from '../src/shared/subscription.ts';
import { computePagesAssetHash } from '../src/server/crypto.ts';
import { classifyCandidate, parseCandidatesText } from '../src/server/screener.ts';
import {
  isAllowedHostname,
  isAllowedProbeTarget,
  isGlobalApiKey,
  isPublicRoutableIp,
} from '../src/server/security.ts';
import { buildVlessProbePacket } from '../src/server/tester.ts';

test('SSRF guards block private, metadata, loopback, and hex-mapped IPv6 addresses', () => {
  assert.equal(isPublicRoutableIp('1.1.1.1'), true);
  assert.equal(isPublicRoutableIp('104.17.147.22'), true);
  assert.equal(isPublicRoutableIp('127.0.0.1'), false);
  assert.equal(isPublicRoutableIp('10.0.0.1'), false);
  assert.equal(isPublicRoutableIp('169.254.169.254'), false);
  assert.equal(isPublicRoutableIp('100.64.0.1'), false);
  assert.equal(isPublicRoutableIp('::ffff:127.0.0.1'), false);
  assert.equal(isPublicRoutableIp('::ffff:7f00:0001'), false);
  assert.equal(isPublicRoutableIp('fd00::1'), false);
  assert.equal(isAllowedHostname('localhost'), false);
  assert.equal(isAllowedHostname('metadata.internal'), false);
  assert.equal(isAllowedProbeTarget('104.17.147.22', 443), true);
  assert.equal(isAllowedProbeTarget('104.17.147.22', 22), false);
  assert.equal(isGlobalApiKey('a'.repeat(37)), true);
  assert.equal(isGlobalApiKey('cfut_valid_scoped_token_1234567890'), false);
});

test('Official Wrangler BLAKE3 asset hashing outputs deterministic 32-char hex', () => {
  const { base64Value, hashHex } = computePagesAssetHash('User-agent: *\nDisallow: /\n', 'txt');
  assert.equal(hashHex.length, 32);
  assert.match(hashHex, /^[a-f0-9]{32}$/);
  assert.equal(base64Value, 'VXNlci1hZ2VudDogKgpEaXNhbGxvdzogLwo=');
});

test('Subscription builder outputs valid Clash Meta YAML, sing-box JSON (with ECH), and stateless codec', () => {
  const uuid = '11111111-2222-4333-8444-555555555555';
  const bundle = buildSubscriptionBundle({
    host: 'cfcat.example.workers.dev',
    uuid,
    wsPath: '/edge',
    nodePrefix: 'CFcat',
    ech: { enabled: true },
    studioOrigin: 'http://127.0.0.1:8787',
  });
  assert.ok(bundle.nodes.length >= 20);
  assert.ok(bundle.clashYaml.includes('ech-opts:'));
  assert.ok(bundle.clashYaml.includes('servername: cfcat.example.workers.dev'));
  const sb = JSON.parse(bundle.singboxJson) as { outbounds: Array<Record<string, unknown>> };
  assert.ok(sb.outbounds.some((o) => o.type === 'vless'));

  const encoded = encodeStatelessSub({ h: 'cfcat.example.workers.dev', u: uuid, p: '/edge', n: 'CFcat', e: 1 });
  const decoded = decodeStatelessSub(encoded);
  assert.equal(decoded.h, 'cfcat.example.workers.dev');
  assert.equal(decoded.u, uuid);
  assert.equal(decoded.p, '/edge');

  const noEchYaml = buildClashYaml({ host: 'cfcat.example.workers.dev', uuid, ech: { enabled: false } });
  assert.equal(noEchYaml.includes('ech-opts:'), false);
  assert.ok(buildSingboxJson({ host: 'cfcat.example.workers.dev', uuid }).includes('CFcat Select'));

  const protectedBundle = buildSubscriptionBundle({
    host: 'cfcat.example.workers.dev',
    uuid,
    wsPath: '/ws-owner01',
    subToken: 'subtok-secret-9988',
    adminPath: '/ctl-owner01',
  });
  assert.equal(protectedBundle.adminUrl, 'https://cfcat.example.workers.dev/ctl-owner01');
  assert.ok(protectedBundle.universalUrl.includes('token=subtok-secret-9988'));
  assert.equal(protectedBundle.universalUrl.includes(uuid), false);
});

test('ProxyIP candidate parser and residential classifier score accurately', () => {
  const parsed = parseCandidatesText(
    '219.76.13.167:443#HK-ISP\n127.0.0.1:443#blocked\n[2606:4700::1]:8443#v6\n'
  );
  assert.equal(parsed.length, 2);
  assert.equal(parsed[0].raw, '219.76.13.167:443');
  assert.equal(parsed[1].port, 8443);

  const resStrong = classifyCandidate(
    true,
    '219.76.13.167',
    { hosting: false, proxy: false, mobile: false, isp: 'HKT Limited', reverse: 'pcd123.netvigator.com' },
    true
  );
  assert.equal(resStrong.grade, 'RESIDENTIAL_STRONG');

  const dc = classifyCandidate(
    true,
    '54.1.2.3',
    { hosting: true, proxy: false, mobile: false, isp: 'Amazon AWS', reverse: 'ec2.amazonaws.com' },
    true
  );
  assert.equal(dc.grade, 'DATACENTER');
});

test('Endpoint parser and VLESS probe packet format', () => {
  const eps = parseEndpointsText('104.17.147.22:443#Fast-01\nvisa.cn:2096#Visa\n');
  assert.equal(eps.length, 2);
  assert.equal(eps[1].port, 2096);

  const pkt = buildVlessProbePacket('11111111-2222-4333-8444-555555555555');
  assert.equal(pkt[0], 0); // VLESS v0
  assert.equal(pkt[18], 1); // TCP
  assert.equal((pkt[19] << 8) | pkt[20], 80); // port 80
});
