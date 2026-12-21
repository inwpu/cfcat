#!/usr/bin/env node
/**
 * CFcat CLI: Zero-token Wrangler deploy, API deploy, KV hot-update,
 * 2-stage residential ProxyIP hunting, and real E2E VLESS+WS+TLS probing.
 */
import { DEFAULT_ENDPOINTS } from '../shared/endpoints.ts';
import { deployViaApi, hotUpdateKvViaApi, inspectCloudflareToken } from '../server/cloudflare.ts';
import { autoHuntProxyIps, screenProxyIpCandidates } from '../server/screener.ts';
import { testNodesWithConcurrency } from '../server/tester.ts';
import {
  deployWorkerViaWrangler,
  getWranglerStatus,
  hotUpdateViaWrangler,
} from '../server/wranglerBridge.ts';

function parseFlags(argv: string[]): { cmd: string; flags: Record<string, string | boolean>; positional: string[] } {
  const [cmd = 'help', ...rest] = argv;
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];

  for (let i = 0; i < rest.length; i++) {
    const token = rest[i];
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq > 0) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = rest[i + 1];
        if (next && !next.startsWith('--')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(token);
    }
  }
  return { cmd, flags, positional };
}

function strFlag(flags: Record<string, string | boolean>, key: string, fallback = ''): string {
  const v = flags[key];
  return typeof v === 'string' ? v : fallback;
}

function boolFlag(flags: Record<string, string | boolean>, key: string): boolean | undefined {
  if (!(key in flags)) return undefined;
  const v = flags[key];
  if (typeof v === 'boolean') return v;
  const s = v.trim().toLowerCase();
  if (s === '1' || s === 'true' || s === 'yes') return true;
  if (s === '0' || s === 'false' || s === 'no') return false;
  return undefined;
}

function requireEnvToken(): string {
  const t = (process.env.CF_API_TOKEN || '').trim();
  if (!t) {
    throw new Error('Missing CF_API_TOKEN environment variable. Run: export CF_API_TOKEN="..."');
  }
  return t;
}

function printHelp(): void {
  console.log(`cfcat CLI

Commands:
  wrangler-status                      Inspect authenticated local Wrangler session & KV list
  wrangler-deploy [--name cfcat]       Deploy Edge Worker + KV via local Wrangler (secure owner-only defaults)
  wrangler-hot --kv-id <id> --host <h> Hot-update KV via local Wrangler (zero redeploy)
  verify-token                         Inspect CF_API_TOKEN permissions & existing Workers/Pages
  deploy [--target worker|pages]       Deploy via CF_API_TOKEN REST API (secure owner-only defaults)
  hot-update --project <name>          Hot-update Workers KV via CF_API_TOKEN (zero redeploy)
  hunt [--region ALL|HK|TW|JP|SG|US|EU] [--only-residential] [--json]
  screen <ip:port ...>                 Screen custom ProxyIP candidates
  probe --host <h> --uuid <u> [--path /] [--limit 10] [--json]

Owner-Protection Flags (deploy / wrangler-deploy / hot-update / wrangler-hot):
  --ws-path </ws-...>                  Custom WebSocket path (fresh deploys auto-generate /ws-<8hex>)
  --strict-ws-path true|false          Enforce exact WebSocket path match (default true)
  --admin-path </ctl-...>              Secret admin console path (fresh deploys auto-generate /ctl-<8hex>)
  --sub-token <token>                  Independent revocable subscription token
  --sub-enabled true|false             Enable or lock /sub subscription endpoint
  --tunnel-enabled true|false          Master tunnel kill-switch
  --allowed-countries <CN,HK>          Restrict access by Cloudflare country code
  --allowed-ips <ip1,cidr2>            Restrict access by source IP or prefix
`);
}

async function main(): Promise<void> {
  const { cmd, flags, positional } = parseFlags(process.argv.slice(2));
  const asJson = Boolean(flags.json);

  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }

  if (cmd === 'wrangler-status') {
    const status = await getWranglerStatus();
    if (asJson) {
      console.log(JSON.stringify(status, null, 2));
      return;
    }
    console.log(
      `Wrangler: available=${status.available} authenticated=${status.authenticated} account="${status.accountName}" (${status.accountId}) kvCount=${status.kvNamespaces.length}`
    );
    return;
  }

  if (cmd === 'wrangler-deploy') {
    const dep = await deployWorkerViaWrangler({
      workerName: strFlag(flags, 'name', 'cfcat'),
      uuid: strFlag(flags, 'uuid') || undefined,
      adminPassword: strFlag(flags, 'admin-password') || undefined,
      adminPath: strFlag(flags, 'admin-path') || undefined,
      subToken: strFlag(flags, 'sub-token') || undefined,
      subEnabled: boolFlag(flags, 'sub-enabled'),
      tunnelEnabled: boolFlag(flags, 'tunnel-enabled'),
      allowedCountries: 'allowed-countries' in flags ? strFlag(flags, 'allowed-countries') : undefined,
      allowedIps: 'allowed-ips' in flags ? strFlag(flags, 'allowed-ips') : undefined,
      wsPath: strFlag(flags, 'ws-path') || undefined,
      strictWsPath: boolFlag(flags, 'strict-ws-path'),
      proxyIp: 'proxy-ip' in flags ? strFlag(flags, 'proxy-ip') : undefined,
      outboundProxy: 'outbound-proxy' in flags ? strFlag(flags, 'outbound-proxy') : undefined,
      disguiseUrl: 'disguise-url' in flags ? strFlag(flags, 'disguise-url') : undefined,
      nodePrefix: strFlag(flags, 'prefix', 'CFcat'),
    });
    if (asJson) {
      console.log(JSON.stringify(dep, null, 2));
      return;
    }
    console.log(`Deployed Worker: ${dep.projectName}`);
    console.log(`Active Host:     https://${dep.activeHost}`);
    console.log(`KV Namespace:    ${dep.kvNamespaceId}`);
    console.log(`UUID:            ${dep.uuid}`);
    console.log(`WS Path:         ${dep.wsPath} (strict=${dep.strictWsPath})`);
    console.log(`Admin Panel:     ${dep.subscription.adminUrl} (pass: ${dep.adminPassword})`);
    console.log(`Sub Token:       ${dep.subToken || dep.uuid} (enabled=${dep.subEnabled !== false})`);
    console.log(`Universal Sub:   ${dep.subscription.universalUrl}`);
    return;
  }

  if (cmd === 'wrangler-hot') {
    const kvId = strFlag(flags, 'kv-id');
    const host = strFlag(flags, 'host');
    if (!kvId || !host) throw new Error('Require --kv-id and --host');
    const res = await hotUpdateViaWrangler({
      kvNamespaceId: kvId,
      host,
      proxyIp: 'proxy-ip' in flags ? strFlag(flags, 'proxy-ip') : undefined,
      outboundProxy: 'outbound-proxy' in flags ? strFlag(flags, 'outbound-proxy') : undefined,
      wsPath: 'ws-path' in flags ? strFlag(flags, 'ws-path') : undefined,
      strictWsPath: boolFlag(flags, 'strict-ws-path'),
      adminPath: 'admin-path' in flags ? strFlag(flags, 'admin-path') : undefined,
      subToken: 'sub-token' in flags ? strFlag(flags, 'sub-token') : undefined,
      subEnabled: boolFlag(flags, 'sub-enabled'),
      tunnelEnabled: boolFlag(flags, 'tunnel-enabled'),
      allowedCountries: 'allowed-countries' in flags ? strFlag(flags, 'allowed-countries') : undefined,
      allowedIps: 'allowed-ips' in flags ? strFlag(flags, 'allowed-ips') : undefined,
    });
    console.log(asJson ? JSON.stringify(res, null, 2) : `KV hot-updated (${res.kvNamespaceId})`);
    return;
  }

  if (cmd === 'verify-token') {
    const info = await inspectCloudflareToken(requireEnvToken());
    console.log(asJson ? JSON.stringify(info, null, 2) : `Account: ${info.accounts[0]?.name} | Workers=${info.canManageWorkers} Pages=${info.canManagePages} DNS=${info.canManageZones}`);
    return;
  }

  if (cmd === 'deploy') {
    const target = strFlag(flags, 'target', 'worker') === 'pages' ? 'pages' : 'worker';
    const dep = await deployViaApi({
      token: requireEnvToken(),
      target,
      projectName: strFlag(flags, 'project') || undefined,
      uuid: strFlag(flags, 'uuid') || undefined,
      adminPassword: strFlag(flags, 'admin-password') || undefined,
      adminPath: strFlag(flags, 'admin-path') || undefined,
      subToken: strFlag(flags, 'sub-token') || undefined,
      subEnabled: boolFlag(flags, 'sub-enabled'),
      tunnelEnabled: boolFlag(flags, 'tunnel-enabled'),
      allowedCountries: 'allowed-countries' in flags ? strFlag(flags, 'allowed-countries') : undefined,
      allowedIps: 'allowed-ips' in flags ? strFlag(flags, 'allowed-ips') : undefined,
      wsPath: strFlag(flags, 'ws-path') || undefined,
      strictWsPath: boolFlag(flags, 'strict-ws-path'),
      proxyIp: strFlag(flags, 'proxy-ip'),
      outboundProxy: strFlag(flags, 'outbound-proxy'),
      customDomain: strFlag(flags, 'custom-domain') || undefined,
    });
    console.log(
      asJson
        ? JSON.stringify(dep, null, 2)
        : `Deployed (${dep.mode}) -> https://${dep.activeHost}\nAdmin: ${dep.subscription.adminUrl}\nWS: ${dep.wsPath} (strict=${dep.strictWsPath})\nSub: ${dep.subscription.universalUrl}`
    );
    return;
  }

  if (cmd === 'hot-update') {
    const token = requireEnvToken();
    const project = strFlag(flags, 'project');
    if (!project) throw new Error('Require --project');
    const info = await inspectCloudflareToken(token);
    const res = await hotUpdateKvViaApi({
      token,
      accountId: strFlag(flags, 'account-id') || info.defaultAccountId,
      projectName: project,
      kvNamespaceId: strFlag(flags, 'kv-id') || undefined,
      proxyIp: 'proxy-ip' in flags ? strFlag(flags, 'proxy-ip') : undefined,
      outboundProxy: 'outbound-proxy' in flags ? strFlag(flags, 'outbound-proxy') : undefined,
      wsPath: 'ws-path' in flags ? strFlag(flags, 'ws-path') : undefined,
      strictWsPath: boolFlag(flags, 'strict-ws-path'),
      adminPath: 'admin-path' in flags ? strFlag(flags, 'admin-path') : undefined,
      subToken: 'sub-token' in flags ? strFlag(flags, 'sub-token') : undefined,
      subEnabled: boolFlag(flags, 'sub-enabled'),
      tunnelEnabled: boolFlag(flags, 'tunnel-enabled'),
      allowedCountries: 'allowed-countries' in flags ? strFlag(flags, 'allowed-countries') : undefined,
      allowedIps: 'allowed-ips' in flags ? strFlag(flags, 'allowed-ips') : undefined,
    });
    console.log(asJson ? JSON.stringify(res, null, 2) : `Hot-updated KV ${res.kvNamespaceId}`);
    return;
  }

  if (cmd === 'hunt') {
    const res = await autoHuntProxyIps({
      region: strFlag(flags, 'region', 'ALL'),
      customFeedUrl: strFlag(flags, 'feed-url'),
    });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    console.log(
      `Hunt done (${res.elapsedSec}s, ${res.region}): harvested=${res.harvestedTotal}, probed=${res.total}, cf_verified=${res.cfVerifiedCount}, residential=${res.residentialCount}`
    );
    if (res.localProxySniffWarning) {
      console.warn(`[warn] ${res.localProxySniffWarning}`);
    }
    const rows = res.results.filter((r) =>
      flags['only-residential']
        ? r.cfProxyOk && (r.grade === 'RESIDENTIAL_STRONG' || r.grade === 'RESIDENTIAL_CANDIDATE')
        : r.cfProxyOk
    );
    for (const r of rows.slice(0, Number(strFlag(flags, 'limit', '20')) || 20)) {
      console.log(
        `  ${r.raw.padEnd(22)} | ${r.gradeLabel.padEnd(26)} | ${(r.cfColo || '-').padEnd(4)} | ${r.countryCode}/${r.city} | ${r.isp} | ${r.latencyMs}ms`
      );
    }
    return;
  }

  if (cmd === 'screen') {
    const res = await screenProxyIpCandidates(positional.join('\n'));
    console.log(asJson ? JSON.stringify(res, null, 2) : `Screened ${res.total}: verified=${res.cfVerifiedCount}, residential=${res.residentialCount}`);
    return;
  }

  if (cmd === 'probe') {
    const host = strFlag(flags, 'host');
    const uuid = strFlag(flags, 'uuid');
    const wsPath = strFlag(flags, 'path', '/');
    const limit = Number(strFlag(flags, 'limit', '10')) || 10;
    if (!host || !uuid) throw new Error('Require --host and --uuid');
    const targets = [
      { id: 1, label: 'Direct Origin', server: host, port: 443, tls: true },
      ...DEFAULT_ENDPOINTS.slice(0, Math.max(0, limit - 1)).map((ep, i) => ({
        id: i + 2,
        label: ep.label,
        server: ep.host,
        port: ep.port,
        tls: ep.tls !== false,
      })),
    ];
    const results = await testNodesWithConcurrency(targets, host, uuid, wsPath, 5);
    if (asJson) {
      console.log(JSON.stringify(results, null, 2));
      return;
    }
    for (const r of results) {
      console.log(
        `  ${r.ok ? 'OK  ' : 'FAIL'} | ${r.label.padEnd(18)} | ${(r.server + ':' + r.port).padEnd(24)} | ${String(r.latencyMs ?? '-').padStart(5)}ms | ${r.detail}`
      );
    }
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(`[cfcat] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
