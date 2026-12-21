# cfcat

Self-contained Cloudflare Workers & Pages personal edge tunnel runtime, private local control workbench, 2-stage residential ProxyIP harvester, and end-to-end VLESS+WS+TLS diagnostic toolkit.

- Repository: `https://github.com/inwpu/cfcat`
- Showcase & Deployment Guide: `https://cfcat.hxorz.com`

## Design Overview

`cfcat` is built from a single TypeScript codebase with zero opaque remote fetches and zero third-party ad/gate wrappers:

- **Edge Tunnel Runtime (`src/edge/worker.ts` + `src/shared/`)**: Compiles to a compact standalone ESM bundle (`dist/edge/_worker.js`). Supports direct TCP with randomized `PROXYIP` fallback pools, full-traffic RFC 1928 `SOCKS5` (IPv4, domain, IPv6 ATYP=4) and `HTTP/HTTPS CONNECT` outbound chaining, UDP:53 DoH relay, ECH-aware subscription output (Clash Meta / sing-box / Base64), and in-isolate Workers KV caching (15s TTL with immediate invalidation on save).
- **Private Local Workbench (`src/server/` + `src/client/`)**: Runs strictly on your local loopback interface (`127.0.0.1:8787`) to manage deployments, hot-update Workers KV without triggering platform redeployments, screen residential ProxyIPs, and run real end-to-end VLESS+WS+TLS penetration probes.
- **CLI (`src/cli/index.ts`)**: Scriptable zero-token Wrangler deployment, stateless Cloudflare REST API v4 deployment, KV hot-updates, ProxyIP hunting, and E2E probing.

## Owner-Only Anti-Abuse Protection Model

Publicly exposed proxy workers attract scanners, open-proxy abuse, and account suspension. `cfcat` enforces personal/owner-only defaults out of the box:

1. **Private WebSocket Path by Default**: Fresh deployments generate a random WebSocket path (`/ws-<8hex>`) with `strict_ws_path: true`, rejecting arbitrary path upgrades.
2. **Secret Admin Console Path & Brute-Force Lockout**: Fresh deployments generate a non-default admin path (`/ctl-<8hex>`). Requests to `/admin` return a neutral decoy when a custom `admin_path` is active. Admin sessions use constant-time HMAC-SHA256 tokens and enforce per-IP login lockout (HTTP `429` after 5 failed attempts).
3. **Decoupled, Revocable Subscription Token & Lock**: Subscriptions authenticate with an independent `sub_token` rather than exposing your VLESS `uuid`, and can be turned off entirely via `sub_enabled: false` after importing profiles to your devices.
4. **Master Tunnel Kill-Switch**: Flip `tunnel_enabled: false` in Workers KV at any time to immediately halt all WebSocket tunnel upgrades without deleting or redeploying the Worker.
5. **Zero Unauthenticated Fingerprinting**: Unauthenticated requests to `/health`, `/admin`, or `/sub` return neutral decoy/403 responses without revealing `cfcat` metadata or UUIDs.
6. **Per-IP Rate Limiting & Strike Blocking**: WebSocket handshakes are rate-limited per IP, and repeated invalid-UUID attempts trigger a temporary per-IP block before opening outbound sockets or hitting KV.
7. **Optional Owner Access Policy**: Restrict access by Cloudflare country code (`allowed_countries`, e.g. `CN,HK`) and/or source IP / CIDR prefix (`allowed_ips`).
8. **Mandatory Destination Firewall**: Blocks self-loops, private/loopback/CGNAT/link-local/cloud-metadata IPv4 and IPv6 addresses, `.local`/`.internal`/`localhost` hostnames, and high-abuse ports (SMTP/SMB/RDP) before both direct TCP connections and SOCKS5/HTTP outbound chaining.

## Private-Only Local Workbench (`127.0.0.1:8787`)

The local Studio server invokes your authenticated `wrangler` CLI and Cloudflare APIs, so it is locked strictly to your own machine:

- **Loopback-Only Bind**: `dev.ts` only binds to `127.0.0.1`, `::1`, or `localhost`. Attempting to start with `HOST=0.0.0.0` (or any non-loopback address) exits immediately with an error unless `CFCAT_ALLOW_NON_LOOPBACK=1` is explicitly set.
- **DNS-Rebinding Protection**: Every local request must carry a `Host` header matching `127.0.0.1`, `localhost`, or `[::1]` (otherwise HTTP `403`).
- **Cross-Site & CSRF Protection**: `/api/*` rejects `Sec-Fetch-Site: cross-site` on both `GET` and `POST`, and rejects cross-origin `POST` requests with HTTP `403`.
- **Bounded Request & Stream Limits**: All `POST` routes enforce a hard 256 KB streaming body cap (`413 Payload Too Large`), malformed JSON returns HTTP `400`, and API error responses strip tokens and stack traces.
- **Stateless Credentials**: Scoped Cloudflare API Tokens are kept only in request memory, never persisted on disk, and 37-char Global API Keys are rejected outright.

## Self-Hosting & Quick Start

Clone the repository and install dependencies (requires Node.js 20+):

```bash
git clone https://github.com/inwpu/cfcat.git
cd cfcat
npm install
```

### Option A: Local Development Workbench

```bash
npm run dev
# Studio UI: http://127.0.0.1:5173
# Local API: http://127.0.0.1:8787
```

### Option B: Production Build & Private Local Server

```bash
npm run build
npm start
# Private Studio: http://127.0.0.1:8787
```

### Option C: Manual Wrangler Deployment

1. Authenticate Wrangler locally:
   ```bash
   npx wrangler login
   ```
2. Build the edge worker bundle:
   ```bash
   npm run build:edge
   ```
3. Copy `wrangler.edge.example.jsonc` to `wrangler.edge.jsonc`, create a KV namespace (`npx wrangler kv namespace create cfcat-kv`), fill in its ID, and deploy:
   ```bash
   npm run deploy:edge
   ```
   (Or use `npm run cli -- wrangler-deploy --name cfcat` to automate KV provisioning, secure random defaults, and deployment in one step.)

## Post-Deployment Subscription & Client Import Guide (部署完成后如何订阅与导入客户端)

Once your Worker or Pages deployment is live, subscribe using your independent revocable `sub_token` (decoupled from your VLESS `uuid`):

### Subscription Endpoints

- **Universal Auto-Detect** (matches client User-Agent automatically):
  `https://<your-domain>/sub?token=<sub_token>`
- **Clash Meta / Mihomo / FlClash / Stash**:
  `https://<your-domain>/sub?token=<sub_token>&target=clash`
- **sing-box 1.11+ / SFA / SFI**:
  `https://<your-domain>/sub?token=<sub_token>&target=singbox`
- **v2rayN / v2rayNG / Shadowrocket (Base64)**:
  `https://<your-domain>/sub?token=<sub_token>&target=base64`

### Importing on Desktop & Mobile

- **Desktop (Clash Verge Rev / FlClash / v2rayN / sing-box)**:
  1. Paste the matching subscription URL above into your client's remote profile importer, **or**
  2. Export the generated YAML / JSON / Base64 profile offline directly from your private local Studio (`http://127.0.0.1:8787`, **Probe & Sub** tab) without exposing any subscription link.
- **Mobile (Shadowrocket / Stash / v2rayNG)**:
  1. Open your private local Studio (`http://127.0.0.1:8787`) and scan the inline offline SVG QR code in the **Active Instance** ledger, **or**
  2. Use the one-click deep links (`clash://`, `shadowrocket://`, `v2rayng://`) or paste the URL directly.

### Recommended Owner Security Workflow

1. **Probe & Optimize First**: In `http://127.0.0.1:8787` (**Probe & Sub** tab), run the real end-to-end VLESS+WS+TLS penetration probe (`www.gstatic.com/generate_204`) and write the fastest reachable endpoints directly to Workers KV.
2. **Import Across Personal Devices**: Import the subscription URL or offline QR/profile into your desktop and mobile clients.
3. **Lock `/sub` Shut**: In **Live KV** (or via CLI `--sub-enabled false`), set `sub_enabled = false`. Already-imported client profiles continue working normally over WebSocket, while any leaked or probed `/sub` link immediately returns a neutral decoy. If you ever add a new device later, temporarily re-enable `sub_enabled` or rotate `sub_token`.

### Deploying the Public Showcase Site (`site/`)

The static documentation & showcase site under `site/` contains zero proxy logic and can be deployed independently as a Cloudflare Workers Assets site:

1. Copy `wrangler.site.jsonc` to `wrangler.site.local.jsonc` (gitignored so your KV ID is never committed).
2. Optionally create a KV namespace for privacy-first page views (PV) and unique visitors (UV):
   ```bash
   npx wrangler kv namespace create cfcat-site-stats
   ```
   Put its ID into `wrangler.site.local.jsonc` under `STATS_KV` (if unbound, `/api/stats` degrades gracefully without failing).
3. Deploy:
   ```bash
   npx wrangler deploy -c wrangler.site.local.jsonc
   ```

## CLI Usage

```bash
# Check local Wrangler OAuth session & KV namespaces
npm run cli -- wrangler-status

# Deploy Edge Worker + KV via local Wrangler (generates random wsPath, adminPath, and subToken)
npm run cli -- wrangler-deploy --name cfcat

# Hot-update Workers KV via Wrangler without redeploying
npm run cli -- wrangler-hot --kv-id <kv-namespace-id> --host <worker-host> \
  --proxy-ip 1.2.3.4:443 \
  --tunnel-enabled true \
  --sub-enabled false \
  --allowed-countries CN,HK

# Deploy via scoped Cloudflare API Token (Workers or Pages Direct Upload)
export CF_API_TOKEN="<your-scoped-cloudflare-token>"
npm run cli -- verify-token
npm run cli -- deploy --target worker --project cfcat
npm run cli -- deploy --target pages --project cfcat --custom-domain node.example.com

# Hot-update Workers KV via API Token
npm run cli -- hot-update --project cfcat \
  --outbound-proxy socks5://user:pass@host:1080 \
  --sub-token <new-revocable-token> \
  --admin-path /ctl-custom

# 2-stage residential ProxyIP harvester & TLS /cdn-cgi/trace verifier
npm run cli -- hunt --region HK --only-residential
npm run cli -- screen 1.2.3.4:443 5.6.7.8:443

# Real end-to-end VLESS+WS+TLS penetration probe
npm run cli -- probe --host cfcat.example.workers.dev --uuid <your-uuid> --path /ws-1234abcd
```

## Verification & Testing

```bash
npm run typecheck
npm test
npm run build
```

## License

MIT License. See [LICENSE](./LICENSE) for details.

## Disclaimer

Intended strictly for personal self-hosted edge connectivity, network diagnostics, and security research. Keep your deployment private using the built-in owner-only controls and adhere to Cloudflare's Terms of Service.
