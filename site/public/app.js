(() => {
  'use strict';

  const I18N = {
    zh: {
      'meta.title': 'cfcat | 自托管个人边缘隧道运行时',
      'nav.arch': '架构原理',
      'nav.abuse': '防滥用机制',
      'nav.deploy': '本地部署',
      'nav.subscribe': '订阅导入',
      'nav.boundary': '安全边界',
      'hero.title': '为个人独享而建的边缘隧道运行时',
      'hero.lead':
        '开源自托管的 Cloudflare Workers 与 Pages 代理栈，将私有本地控制面、住宅 ProxyIP 验真与多层防滥用边界融为一体。',
      'hero.cta': '查看源码部署指南',
      'flow.tab.owner': 'Owner Tunnel（个人隧道）',
      'flow.tab.kv': 'Zero-Redeploy KV（热更新）',
      'flow.tab.abuse': 'Blocked Abuse（拦截滥用）',
      'flow.label.path': '信号路径',
      'flow.label.outcome': '运行结果',
      'arch.title': '架构与实现原理',
      'arch.intro':
        'cfcat 从零采用单一 TypeScript 代码库构建，将边缘代理内核、本地私有控制面与真实链路验真解耦为三个可审计模块。',
      'arch.r1.title': '单源 TypeScript 边缘运行时',
      'arch.r1.body':
        '边缘核心源码全部位于 src/edge/worker.ts，编译为约 50 KB 的独立 ESM 产物 dist/edge/_worker.js，运行期不拉取任何远程脚本。内置 15 秒 Isolate 级 Workers KV 内存缓存并在保存配置时主动失效，同时支持原生 cloudflare:sockets 直连、随机化住宅 ProxyIP 池回退、RFC 1928 SOCKS5（IPv4、域名与 IPv6 ATYP=4）及 HTTP CONNECT 全流量出站链。',
      'arch.r2.title': '仅限本地回环的 127.0.0.1:8787 控制面',
      'arch.r2.body':
        '本地工作台服务（src/server/dev.ts）默认强制绑定 127.0.0.1:8787，拒绝非回环监听地址，绝不部署到公网。服务端启用严格的 Host 头校验防御 DNS Rebinding，拦截所有跨站 Sec-Fetch-Site 请求并限制 POST 体积在 256 KB 以内。支持 Wrangler CLI 零令牌直连部署，以及基于最小权限 API Token 的 Cloudflare Pages Direct Upload（采用官方 BLAKE3 资产哈希算法）。',
      'arch.r3.title': '端到端隧道探针与两段式住宅 ProxyIP 验真',
      'arch.r3.body':
        '诊断模块（src/server/tester.ts）不依赖模拟 Ping，而是真实发起 WebSocket 握手、校验 VLESS UUID 并穿透边缘节点请求 www.gstatic.com/generate_204；当明文 SNI 遭遇干扰时自动切换 cloudflare-ech.com 验证。两段式 ProxyIP 筛选器（src/server/screener.ts）先批量剔除机房 ASN，再向 /cdn-cgi/trace 发起真实 TLS 反代核验并强制要求出口 IP 不等于本机 IP，杜绝伪代理假阳性。',
      'abuse.title': '单人独享与防封号保护',
      'abuse.intro':
        '面向公开扫描器、订阅链接泄漏与代理滥用场景，cfcat 在入口鉴权、出站目标与本地控制面布设八层硬性防御，防止陌生流量耗尽配额或触发账号封禁。',
      'abuse.filter.all': '全部防线',
      'abuse.filter.entry': '边缘入口拦截',
      'abuse.filter.auth': '鉴权与订阅隔离',
      'abuse.filter.outbound': '出站与控制面边界',
      'abuse.col.layer': '防御机制与配置项',
      'abuse.col.threat': '拦截的滥用风险',
      'abuse.col.action': '触发后的确定性响应',
      'abuse.r1.name': '随机严格 WebSocket 路径',
      'abuse.r1.threat': '扫描器向根路径 / 或常见路径盲测代理特征',
      'abuse.r1.action': '拒绝升级并返回伪装页，不暴露代理指纹',
      'abuse.r2.name': '隐藏管理路径与爆破熔断',
      'abuse.r2.threat': '对 /admin 发起字典撞库或探测未授权 /health 接口',
      'abuse.r2.action': '默认 /admin 与未鉴权 /health 返回伪装；连续错 5 次触发 10 分钟 HTTP 429 锁定',
      'abuse.r3.name': '独立可吊销订阅令牌与总闸',
      'abuse.r3.threat': '订阅地址被转发后导致核心 VLESS UUID 永久泄漏',
      'abuse.r3.action': '导入客户端后关闭 sub_enabled 或轮换 sub_token，/sub 立即返回 403/伪装',
      'abuse.r4.name': '单 IP 限速与错误 UUID 击穿封禁',
      'abuse.r4.threat': '恶意并发握手刷爆 Workers 请求与 KV 读取配额',
      'abuse.r4.action': '单 IP 错误 5 次直接封禁 15 分钟，拦截期间零出站套接字、零 KV 查询',
      'abuse.r5.name': '国家与源 IP 白名单策略',
      'abuse.r5.threat': '非本人所在地区或陌生网络段尝试接入边缘节点',
      'abuse.r5.action': '基于 cf.country 与 CF-Connecting-IP 前缀前置校验，未命中直接静默丢弃',
      'abuse.r6.name': '强制出站 SSRF、回环与垃圾邮件端口防火墙',
      'abuse.r6.threat': '利用出站链路探测云元数据、内网端口、自回环或发送 SMTP 垃圾邮件',
      'abuse.r6.action': '在直连与上游代理拨号前一律阻断私有网段、自回环域名及 25/465/587/445/3389 端口',
      'abuse.r7.name': 'KV 主隧道紧急急停开关',
      'abuse.r7.threat': '发现异常流量波动时需秒级切断入口且来不及重新部署代码',
      'abuse.r7.action': '写入 KV 后全边缘节点立即拒绝新 WebSocket 升级，同时保留管理面可恢复',
      'abuse.r8.name': '本地 127.0.0.1:8787 私有工作台隔离',
      'abuse.r8.threat': '误将控制工作台暴露公网或被恶意网页发起本地 DNS Rebinding 攻击',
      'abuse.r8.action': '拒绝 0.0.0.0 启动，非本地 Host 与跨站请求一律 HTTP 403，且永不公开托管',
      'deploy.title': '从源码部署你自己的实例',
      'deploy.intro':
        '所有部署与热更新均在你自己的本地电脑上完成，代码直接发布到你名下的 Cloudflare 账号，无需信任任何第三方在线部署站点。',
      'deploy.tab.pages': '方式一：Pages Direct Upload（推荐生产使用）',
      'deploy.tab.wrangler': '方式二：本地 Wrangler CLI 调试与验证',
      'deploy.tab.harden': '方式三：部署后防滥用加固清单',
      'deploy.p1.s1.title': '拉取开源仓库并在本地构建',
      'deploy.p1.s1.desc':
        '需要 Node.js 20 及以上版本。执行构建后会同时产出边缘产物 dist/edge/_worker.js 与本地控制面服务端。',
      'deploy.p1.s2.title': '仅在本地回环启动私有控制工作台',
      'deploy.p1.s2.desc':
        '工作台强制绑定 127.0.0.1:8787。在浏览器打开后选择 Pages Direct Upload，传入最小权限 Scoped API Token（仅勾选 Pages Edit、Workers KV Storage Edit；系统会自动拒绝 Global API Key）。',
      'deploy.p1.s3.title': '可选：通过无头 CLI 直接发布至 Cloudflare Pages',
      'deploy.p1.s3.desc':
        'CLI 使用与官方 Wrangler 一致的 BLAKE3 资产哈希直接上传 _worker.js，并自动生成随机 ws_path、隐藏 admin_path 与独立 sub_token。',
      'deploy.p2.s1.title': '零令牌登录本机 Wrangler 会话',
      'deploy.p2.s1.desc':
        '适合本地快速调试，无需在 Cloudflare 后台手动创建 API Token，直接复用你本机的 Wrangler OAuth 登录态。',
      'deploy.p2.s2.title': '创建 KV 命名空间并部署个人边缘节点',
      'deploy.p2.s2.desc':
        '该命令会编译最新的 TypeScript 边缘运行时，自动配置 Workers KV 绑定，并输出你专属的随机路径与管理凭证。',
      'deploy.p2.s3.title': '筛选住宅 ProxyIP、零重部署热更新与 E2E 探针验证',
      'deploy.p2.s3.desc':
        '通过两段式验证挑选可用住宅代理并直接热写入 KV，最后发起真实的 VLESS+WS+TLS 端到端探测。',
      'deploy.p3.intro': '逐项核对以下单人独享加固步骤，将公开探测面与封号风险压降至最低：',
      'deploy.p3.c1.title': '确认随机 ws_path 与 strict_ws_path=true',
      'deploy.p3.c1.desc':
        '避免使用默认根路径 /，确保任何未命中随机路径的 WebSocket 请求直接返回伪装页。',
      'deploy.p3.c2.title': '启用自定义 admin_path 并验证 /admin 已伪装',
      'deploy.p3.c2.desc':
        '将管理路径设为 /ctl-<random-hex> 并设置高强度密码，验证访问 /admin 与未带令牌的 /health 不会泄漏 cfcat 特征。',
      'deploy.p3.c3.title': '导入设备后关闭 sub_enabled 订阅开关',
      'deploy.p3.c3.desc':
        '日常始终使用独立 sub_token 拉取订阅；当个人设备全部导入完毕，直接通过 KV 热更新关闭 sub_enabled 彻底停用 /sub。',
      'deploy.p3.c4.title': '配置 owner_policy 国家与常用 IP 白名单',
      'deploy.p3.c4.desc':
        '根据你实际所在区域设置 allowed_countries（如 CN,HK），必要时追加家庭或办公出口 IP 前缀至 allowed_ips。',
      'deploy.p3.c5.title': '设置 HTTPS 伪装站点并保留 KV 急停演练',
      'deploy.p3.c5.desc':
        '为根路径配置合法公网 HTTPS disguise_url，并确认自己能通过本地控制台或 CLI 秒级切换 tunnel_enabled=false。',
      'deploy.p3.c6.title': '严禁公网暴露 127.0.0.1:8787 本地工作台',
      'deploy.p3.c6.desc':
        '仅在需要使用时于本机运行 npm start，用毕即停；切勿对 8787 端口配置公网反向代理、内网穿透或 0.0.0.0 监听。',
      'sub.title': '部署完成后如何订阅与导入',
      'sub.intro':
        '订阅接口强制使用独立可吊销的 sub_token 而非核心 VLESS UUID，并支持在 127.0.0.1:8787 本地工作台直接离线导出配置文件或扫描 SVG 二维码。',
      'sub.urls.title': '标准订阅链接格式（使用独立 sub_token）',
      'sub.col.client': '适用客户端',
      'sub.col.endpoint': '订阅 URL 模板',
      'sub.col.copy': '操作',
      'sub.u1.name': '通用自动识别（按客户端 UA 返回）',
      'sub.u2.name': 'Clash Meta / Mihomo / FlClash / Stash',
      'sub.u3.name': 'sing-box 1.11+ / SFA / SFI',
      'sub.u4.name': 'v2rayN / v2rayNG / Shadowrocket（Base64）',
      'sub.import.title': '桌面端与移动端导入步骤',
      'sub.tab.desktop': '桌面端客户端',
      'sub.tab.mobile': '移动端客户端',
      'sub.desk.c1.title': 'Clash Verge Rev / FlClash / v2rayN / sing-box（URL 订阅）',
      'sub.desk.c1.i1':
        '在本地 127.0.0.1:8787 工作台的部署台账中复制带 sub_token 的对应目标链接（不要填入原始 VLESS UUID）。',
      'sub.desk.c1.i2':
        'Clash 系选择 &target=clash，sing-box 1.11+ 选择 &target=singbox，v2rayN 选择 &target=base64 后直接粘贴导入。',
      'sub.desk.c2.title': '完全离线 YAML / JSON 导出（零公网订阅暴露）',
      'sub.desk.c2.i1':
        '直接在本地 127.0.0.1:8787 的「离线订阅与探针」视图生成 Clash YAML 或 sing-box JSON 并保存到本机磁盘。',
      'sub.desk.c2.i2': '将本地文件直接拖入客户端即可使用，全程无需对外开放 /sub 接口。',
      'sub.mob.c1.title': 'Shadowrocket / Stash / v2rayNG（离线 SVG 二维码直扫）',
      'sub.mob.c1.i1':
        '在电脑打开 127.0.0.1:8787，工作台在浏览器本地渲染离线 SVG 二维码，不请求任何外部二维码接口。',
      'sub.mob.c1.i2': '使用手机客户端扫码直接写入单条节点或订阅配置，无需在聊天软件中转发敏感链接。',
      'sub.mob.c2.title': 'SFA / SFI / Stash / Shadowrocket（订阅链接导入）',
      'sub.mob.c2.i1':
        'Shadowrocket 与 v2rayNG 添加 &target=base64 订阅；Stash 使用 &target=clash；SFA / SFI 使用 &target=singbox。',
      'sub.mob.c2.i2': '也可在移动端浏览器或备忘录点击客户端支持的订阅协议链接完成一键导入。',
      'sub.wf.title': '推荐单人安全导入工作流',
      'sub.wf.s1.title': '先在 127.0.0.1:8787 执行真实 E2E 测速并写入最快端点',
      'sub.wf.s1.desc':
        '通过 VLESS+WS+TLS 端到端探针筛选出延迟最低的优选域名与验真住宅 ProxyIP，一键热写入 Workers KV。',
      'sub.wf.s2.title': '使用独立 sub_token 或离线二维码导入所有个人设备',
      'sub.wf.s2.desc':
        '在自己的电脑与手机客户端完成订阅拉取或离线文件导入，确认连通性与节点列表无误。',
      'sub.wf.s3.title': '立即在 KV 中关闭 sub_enabled=false 锁死 /sub 入口',
      'sub.wf.s3.desc':
        '已导入客户端的节点继续正常使用不受任何影响；此后即便旧订阅 URL 意外泄漏，/sub 也会直接返回 403 或伪装页。',
      'boundary.title': '公开展示与私有控制的严格边界',
      'boundary.intro':
        '公开站点 cfcat.hxorz.com 仅托管纯静态开源说明页面与匿名访客计数，不包含任何代理转发代码、个人凭证或可访问的管理接口。',
      'boundary.local.title': '永远留在你本机（127.0.0.1:8787）',
      'boundary.local.i1':
        '本地控制工作台（src/server/dev.ts），强制回环监听且拒绝跨站与 DNS Rebinding 请求。',
      'boundary.local.i2':
        '你的 Cloudflare Wrangler 登录会话与浏览器会话内存中的 Scoped API Token（零落盘）。',
      'boundary.local.i3':
        '你的私有 UUID、管理密码、自定义隐藏路径与住宅 ProxyIP 探针扫描操作。',
      'boundary.edge.title': '仅部署到你自己的 Cloudflare 账号',
      'boundary.edge.i1':
        '从开源代码自行编译的约 50 KB 边缘运行时 _worker.js，无任何硬编码账号 ID 或回传遥测。',
      'boundary.edge.i2':
        '存放于你私有 Workers KV 中的运行时策略（默认开启随机路径、伪装站与 SSRF 端口防火墙）。',
      'boundary.edge.i3':
        '可随时通过 tunnel_enabled 与 sub_enabled 秒级冻结的单人独享入口。',
      'footer.license': 'MIT Open Source',
      'stats.pv': '访问量 (PV)',
      'stats.uv': '访客量 (UV)',
      'footer.compliance':
        '仅限个人合法自用与网络技术学习研究。请遵守所在地法律法规及 Cloudflare 服务条款，勿将个人节点公开分享或用于商业分发。访客统计仅对哈希指纹计数，不存储原始 IP 地址。',
      'btn.copy': '复制',
      'btn.copied': '已复制',
    },
    en: {
      'meta.title': 'cfcat | Self-hosted private edge tunnel runtime',
      'nav.arch': 'Architecture',
      'nav.abuse': 'Anti-abuse',
      'nav.deploy': 'Self-host',
      'nav.subscribe': 'Subscribe',
      'nav.boundary': 'Boundaries',
      'hero.title': 'Private edge tunnels built for one owner',
      'hero.lead':
        'An open-source Cloudflare Workers and Pages runtime with a loopback-locked workbench, residential ProxyIP verification, and strict anti-abuse defenses.',
      'hero.cta': 'Read deployment guide',
      'flow.tab.owner': 'Owner Tunnel',
      'flow.tab.kv': 'Zero-Redeploy KV',
      'flow.tab.abuse': 'Blocked Abuse',
      'flow.label.path': 'Signal path',
      'flow.label.outcome': 'Runtime behavior',
      'arch.title': 'How cfcat works under the hood',
      'arch.intro':
        'Built from scratch in a single auditable TypeScript repository, separating the edge runtime, local private control plane, and real end-to-end verification.',
      'arch.r1.title': 'Single-source TypeScript edge runtime',
      'arch.r1.body':
        'The entire edge proxy compiles from src/edge/worker.ts into a self-contained ~50 KB ESM bundle (dist/edge/_worker.js) with zero remote fetches at runtime. It combines a 15-second in-isolate Workers KV cache with instant purge on save, native cloudflare:sockets TCP dialing, randomized residential ProxyIP fallback pools, RFC 1928 SOCKS5 (IPv4, domain, and IPv6 ATYP=4), and HTTP CONNECT outbound chaining.',
      'arch.r2.title': 'Loopback-locked 127.0.0.1:8787 control plane',
      'arch.r2.body':
        'The local workbench (src/server/dev.ts) binds strictly to 127.0.0.1:8787, refuses non-loopback hosts by default, and is never deployed publicly. Incoming requests pass strict Host DNS-rebinding checks, cross-site Sec-Fetch-Site rejection, and a 256 KB body ceiling. It deploys via local Wrangler zero-token sessions or Scoped API Token Pages Direct Upload using official BLAKE3 asset hashing.',
      'arch.r3.title': 'End-to-end tunnel probing and 2-stage residential verification',
      'arch.r3.body':
        'Instead of synthetic pings, src/server/tester.ts performs a real WebSocket upgrade, authenticates the VLESS UUID, and fetches www.gstatic.com/generate_204 through your edge worker, automatically falling back to cloudflare-ech.com when plain SNI is blocked. The 2-stage screener (src/server/screener.ts) drops datacenter ASNs first, then verifies real TLS reverse proxying via /cdn-cgi/trace while excluding your own caller IP.',
      'abuse.title': 'Owner-only defenses against public abuse',
      'abuse.intro':
        'Public scanners, leaked subscription links, and open relay abuse get Cloudflare accounts suspended. cfcat enforces eight hard boundaries across entry auth, outbound sockets, and local control.',
      'abuse.filter.all': 'All layers',
      'abuse.filter.entry': 'Edge entry',
      'abuse.filter.auth': 'Auth and subscription',
      'abuse.filter.outbound': 'Outbound and control',
      'abuse.col.layer': 'Defense layer and setting',
      'abuse.col.threat': 'Abuse vector blocked',
      'abuse.col.action': 'Deterministic response',
      'abuse.r1.name': 'Randomized strict WebSocket path',
      'abuse.r1.threat': 'Scanners probing / or common paths to fingerprint proxy upgrades',
      'abuse.r1.action': 'Rejects upgrade and returns decoy content with zero fingerprint leak',
      'abuse.r2.name': 'Secret admin route and brute-force lockout',
      'abuse.r2.threat': 'Password spraying /admin or probing unauthenticated /health endpoints',
      'abuse.r2.action': 'Default /admin and unauthenticated /health serve decoy; 5 failures lock IP for 10m with HTTP 429',
      'abuse.r3.name': 'Revocable sub_token and subscription switch',
      'abuse.r3.threat': 'Shared subscription links permanently exposing your core VLESS UUID',
      'abuse.r3.action': 'Flip sub_enabled=false or rotate sub_token after device import; /sub immediately returns 403/decoy',
      'abuse.r4.name': 'Per-IP WS rate limit and invalid-UUID strike ban',
      'abuse.r4.threat': 'High-rate invalid handshakes exhausting Workers requests or KV read quotas',
      'abuse.r4.action': '5 invalid UUID attempts ban that IP for 15 minutes with zero sockets dialed and zero KV reads',
      'abuse.r5.name': 'Country and source IP allowlist',
      'abuse.r5.threat': 'Traffic originating outside your home region or approved IP prefixes',
      'abuse.r5.action': 'Checks cf.country and CF-Connecting-IP upfront and drops unmatched requests silently',
      'abuse.r6.name': 'Mandatory SSRF, self-loop, and SMTP port firewall',
      'abuse.r6.threat': 'Probing cloud metadata, private LANs, self-loops, or sending SMTP spam',
      'abuse.r6.action': 'Blocks private CIDRs, loopback, self-host loops, and ports 25/465/587/445/3389 before any dial',
      'abuse.r7.name': 'Master KV tunnel kill-switch',
      'abuse.r7.threat': 'Unexpected traffic spikes requiring an instant shutdown without code redeploy',
      'abuse.r7.action': 'Setting tunnel_enabled=false in KV blocks all new WebSocket tunnels immediately',
      'abuse.r8.name': 'Loopback-only 127.0.0.1:8787 studio boundary',
      'abuse.r8.threat': 'Accidental public exposure of the workbench or browser DNS-rebinding attacks',
      'abuse.r8.action': 'Refuses 0.0.0.0 startup, returns HTTP 403 on foreign Host or cross-site requests, never hosted publicly',
      'deploy.title': 'Deploy your own instance from source',
      'deploy.intro':
        'Run every build, deploy, and KV hot-update directly from your own workstation into your own Cloudflare account with zero third-party middlemen.',
      'deploy.tab.pages': 'Method 1: Pages Direct Upload (Recommended)',
      'deploy.tab.wrangler': 'Method 2: Local Wrangler CLI & verification',
      'deploy.tab.harden': 'Method 3: Post-deploy hardening checklist',
      'deploy.p1.s1.title': 'Clone the repository and build locally',
      'deploy.p1.s1.desc':
        'Requires Node.js 20+. Building compiles both the edge bundle dist/edge/_worker.js and the local loopback control server.',
      'deploy.p1.s2.title': 'Start the loopback-only workbench on 127.0.0.1:8787',
      'deploy.p1.s2.desc':
        'Open http://127.0.0.1:8787 in your local browser, select Pages Direct Upload, and paste a Scoped API Token (Pages Edit + Workers KV Storage Edit; Global API Keys are rejected).',
      'deploy.p1.s3.title': 'Optional: deploy headless to Cloudflare Pages via CLI',
      'deploy.p1.s3.desc':
        'The CLI computes Wrangler-compatible BLAKE3 asset hashes and provisions random ws_path, secret admin_path, and decoupled sub_token automatically.',
      'deploy.p2.s1.title': 'Authenticate local Wrangler with zero API tokens',
      'deploy.p2.s1.desc':
        'Ideal for local testing and rapid iteration using your existing Wrangler OAuth session without creating separate API Tokens.',
      'deploy.p2.s2.title': 'Provision KV and deploy your private Edge Worker',
      'deploy.p2.s2.desc':
        'Compiles the latest TypeScript runtime, binds a fresh Workers KV namespace, and prints your randomized private credentials.',
      'deploy.p2.s3.title': 'Hunt residential ProxyIPs, hot-update KV, and run E2E probe',
      'deploy.p2.s3.desc':
        'Verify genuine residential exit IPs via 2-stage screening, hot-write the result to KV without redeploying, and probe end-to-end.',
      'deploy.p3.intro':
        'Verify each owner-only hardening step below to minimize scan surface and keep your account safe:',
      'deploy.p3.c1.title': 'Verify random ws_path and strict_ws_path=true',
      'deploy.p3.c1.desc':
        'Avoid mounting WebSocket upgrades on /. Confirm mismatched paths receive decoy responses.',
      'deploy.p3.c2.title': 'Set custom admin_path and verify /admin serves decoy',
      'deploy.p3.c2.desc':
        'Use a randomized /ctl-<random-hex> route with a strong password, and confirm /admin plus unauthenticated /health leak no cfcat metadata.',
      'deploy.p3.c3.title': 'Disable sub_enabled after importing devices',
      'deploy.p3.c3.desc':
        'Always pull subscriptions with independent sub_token, then set sub_enabled=false via KV hot-update once your devices are configured.',
      'deploy.p3.c4.title': 'Configure owner_policy country and IP allowlist',
      'deploy.p3.c4.desc':
        'Set allowed_countries to match your own location and optionally restrict allowed_ips to your known network prefixes.',
      'deploy.p3.c5.title': 'Configure HTTPS disguise_url and test KV kill-switch',
      'deploy.p3.c5.desc':
        'Point root requests to a valid public HTTPS camouflage site and confirm you can flip tunnel_enabled=false in seconds.',
      'deploy.p3.c6.title': 'Keep 127.0.0.1:8787 strictly local',
      'deploy.p3.c6.desc':
        'Run npm start only when administering your node and stop it afterwards; never reverse-proxy or expose port 8787 to the public internet.',
      'sub.title': 'Subscribe and import nodes after deployment',
      'sub.intro':
        'Subscriptions authenticate with an independent revocable sub_token instead of your raw VLESS UUID, and 127.0.0.1:8787 also supports fully offline config exports and local SVG QR codes.',
      'sub.urls.title': 'Subscription URL templates (revocable sub_token)',
      'sub.col.client': 'Client family',
      'sub.col.endpoint': 'Subscription URL template',
      'sub.col.copy': 'Action',
      'sub.u1.name': 'Universal auto-detect (matches client User-Agent)',
      'sub.u2.name': 'Clash Meta / Mihomo / FlClash / Stash',
      'sub.u3.name': 'sing-box 1.11+ / SFA / SFI',
      'sub.u4.name': 'v2rayN / v2rayNG / Shadowrocket (Base64)',
      'sub.import.title': 'Desktop and mobile client import steps',
      'sub.tab.desktop': 'Desktop clients',
      'sub.tab.mobile': 'Mobile clients',
      'sub.desk.c1.title': 'Clash Verge Rev / FlClash / v2rayN / sing-box (URL subscribe)',
      'sub.desk.c1.i1':
        'Copy the sub_token URL for your target client from the 127.0.0.1:8787 active ledger (never expose your raw VLESS UUID).',
      'sub.desk.c1.i2':
        'Use &target=clash for Clash clients, &target=singbox for sing-box 1.11+, or &target=base64 for v2rayN.',
      'sub.desk.c2.title': 'Offline YAML / JSON export (zero public /sub exposure)',
      'sub.desk.c2.i1':
        'Open the local 127.0.0.1:8787 Probe & Sub view and export Clash YAML or sing-box JSON directly to disk.',
      'sub.desk.c2.i2':
        'Import the local file into your desktop client without ever enabling remote /sub downloads.',
      'sub.mob.c1.title': 'Shadowrocket / Stash / v2rayNG (offline SVG QR scan)',
      'sub.mob.c1.i1':
        'Open 127.0.0.1:8787 on your computer; QR codes render locally as offline SVGs with zero third-party QR APIs.',
      'sub.mob.c1.i2':
        'Scan the QR code straight from your mobile client so credentials never pass through messaging apps.',
      'sub.mob.c2.title': 'SFA / SFI / Stash / Shadowrocket (subscription URL or deep link)',
      'sub.mob.c2.i1':
        'Add &target=base64 in Shadowrocket or v2rayNG, &target=clash in Stash, or &target=singbox in SFA / SFI.',
      'sub.mob.c2.i2':
        'You can also import via your mobile client deep-link handler directly on your device.',
      'sub.wf.title': 'Recommended owner import workflow',
      'sub.wf.s1.title': 'Probe E2E latency on 127.0.0.1:8787 and write fastest endpoints to KV',
      'sub.wf.s1.desc':
        'Run the real VLESS+WS+TLS probe to verify clean endpoints and residential ProxyIPs, then hot-write them to Workers KV.',
      'sub.wf.s2.title': 'Import on all personal devices via sub_token or offline QR',
      'sub.wf.s2.desc':
        'Pull the subscription or import offline configs across your own desktop and mobile clients and verify connectivity.',
      'sub.wf.s3.title': 'Lock /sub shut by setting sub_enabled=false in KV',
      'sub.wf.s3.desc':
        'Already-imported nodes continue operating normally while any leaked subscription URL immediately returns 403 or decoy.',
      'boundary.title': 'Strict boundary between public showcase and private control',
      'boundary.intro':
        'This public site (cfcat.hxorz.com) serves pure static documentation and privacy-first hashed visit counts only. It contains zero proxy handlers, zero private credentials, and zero live admin endpoints.',
      'boundary.local.title': 'Always stays on your machine (127.0.0.1:8787)',
      'boundary.local.i1':
        'The local workbench (src/server/dev.ts), bound to loopback only with Host DNS-rebinding and Sec-Fetch-Site enforcement.',
      'boundary.local.i2':
        'Your local Wrangler OAuth session and in-memory Scoped API Tokens, with zero server-side secret persistence.',
      'boundary.local.i3':
        'Your private UUID, admin password, secret routes, and residential ProxyIP probe runs.',
      'boundary.edge.title': 'Deployed only inside your own Cloudflare account',
      'boundary.edge.i1':
        'Your self-built ~50 KB _worker.js edge runtime compiled from open source with zero hardcoded account IDs or telemetry.',
      'boundary.edge.i2':
        'Runtime policy stored in your private Workers KV (random strict paths, decoy root, and destination SSRF firewall enabled).',
      'boundary.edge.i3':
        'An owner-only edge entrypoint you can freeze immediately via tunnel_enabled and sub_enabled.',
      'footer.license': 'MIT Open Source',
      'stats.pv': 'Page views (PV)',
      'stats.uv': 'Unique visitors (UV)',
      'footer.compliance':
        'Intended strictly for lawful personal self-hosting and network engineering research. Comply with local regulations and Cloudflare Terms of Service; never redistribute nodes publicly. Visit counters store salted hashes only and never record raw IP addresses.',
      'btn.copy': 'Copy',
      'btn.copied': 'Copied',
    },
  };

  const FLOW_SCENARIOS = {
    owner: {
      zh: {
        badge: 'HTTP 101 Switching Protocols / 零特征泄漏',
        path: '个人客户端 -> /ws-<hex> -> 三重防线放行 -> cfcat ESM -> 验证出站 TCP',
        summary:
          '随机路径、独立 UUID、国家/IP 白名单与出站 SSRF 防火墙全部校验通过后，边缘 Isolate 才通过直连、住宅 ProxyIP 池或 SOCKS5/HTTP CONNECT 拨号。',
        clientTitle: '个人客户端',
        clientLine1: 'VLESS + WS + TLS / ECH',
        clientLine2: '/ws-<hex> + Owner UUID',
        gatesTitle: '边缘三道防御门',
        gate1: '1. 随机路径与总闸 [通过]',
        gate2: '2. UUID 与 IP 封禁 [通过]',
        gate3: '3. SSRF 与端口防线 [通过]',
        localTitle: '127.0.0.1:8787',
        localLine1: '仅本地回环控制台',
        localLine2: 'Host + Sec-Fetch 守卫',
        kvTitle: 'Workers KV 配置面',
        kvLine1: '15s cache + instant purge',
        kvLine2: '缓存命中，零额外控制请求',
        rtTitle: 'cfcat 运行时',
        rtLine1: '~50 KB ESM',
        rtLine2: 'cloudflare:sockets',
        outTitle: '受控出站目标',
        outLine1: '直连 / 住宅 ProxyIP',
        outLine2: 'SOCKS5 v4+v6 / HTTP',
        decoyTitle: '伪装页 / 403 丢弃',
        decoyLine1: '待命（未触发）',
      },
      en: {
        badge: 'HTTP 101 Switching Protocols / 0 metadata leaked',
        path: 'Owner Client -> /ws-<hex> -> Defense Gates PASS -> cfcat ESM -> Verified Outbound',
        summary:
          'Only after randomized path, owner UUID, country/IP policy, and destination SSRF firewall all pass does the edge isolate dial direct TCP, ProxyIP pool, or SOCKS5/HTTP CONNECT.',
        clientTitle: 'Owner Client',
        clientLine1: 'VLESS + WS + TLS / ECH',
        clientLine2: '/ws-<hex> + Owner UUID',
        gatesTitle: 'Edge Defense Gates',
        gate1: '1. strict_ws_path [PASS]',
        gate2: '2. UUID + Geo/IP [PASS]',
        gate3: '3. SSRF / SMTP fw [PASS]',
        localTitle: '127.0.0.1:8787',
        localLine1: 'Loopback-only studio',
        localLine2: 'Host + Sec-Fetch Guard',
        kvTitle: 'Workers KV Control',
        kvLine1: '15s cache + instant purge',
        kvLine2: 'Cache hit, zero control hop',
        rtTitle: 'cfcat Runtime',
        rtLine1: '~50 KB ESM',
        rtLine2: 'cloudflare:sockets',
        outTitle: 'Verified Outbound',
        outLine1: 'Direct / ProxyIP Pool',
        outLine2: 'SOCKS5 v4+v6 / HTTP',
        decoyTitle: 'Decoy / 403 Drop',
        decoyLine1: 'Standby (idle)',
      },
    },
    kv: {
      zh: {
        badge: 'KV 热写入生效 / 无需重部署 _worker.js',
        path: '127.0.0.1:8787 本地控制台 -> Workers KV 写入 -> 15s 缓存失效 -> cfcat 运行时生效',
        summary:
          '本地控制面通过 Wrangler CLI 或最小权限 API Token 更新 ProxyIP、tunnel_enabled 或 sub_enabled，边缘运行时在 15 秒 TTL 内自动同步或由管理保存即时刷新。',
        clientTitle: '个人客户端',
        clientLine1: '现有连接不中断',
        clientLine2: '新会话应用新 KV 策略',
        gatesTitle: '边缘三道防御门',
        gate1: '1. 按最新 KV 策略判定',
        gate2: '2. sub_token 随时轮换',
        gate3: '3. 防火墙规则常驻生效',
        localTitle: '127.0.0.1:8787',
        localLine1: 'Wrangler / Scoped Token',
        localLine2: '本机单向写入 Workers KV',
        kvTitle: 'Workers KV 热配置',
        kvLine1: '写入 meta 配置 JSON',
        kvLine2: '15s TTL + 保存即时刷新',
        rtTitle: 'cfcat 运行时',
        rtLine1: '零重部署热加载',
        rtLine2: 'ProxyIP / 急停同步',
        outTitle: '受控出站目标',
        outLine1: '切换新验真住宅 IP',
        outLine2: 'SOCKS5 v4+v6 / HTTP',
        decoyTitle: '伪装页 / 403 丢弃',
        decoyLine1: '待命（策略就绪）',
      },
      en: {
        badge: 'KV hot-write active / zero _worker.js redeploy',
        path: '127.0.0.1:8787 Studio -> Workers KV write -> 15s cache refresh -> cfcat ESM',
        summary:
          'Your local workbench writes updated ProxyIP, tunnel_enabled, or sub_enabled fields via Wrangler or Scoped API Token; edge isolates sync within 15s or immediately on admin save.',
        clientTitle: 'Owner Client',
        clientLine1: 'Active sessions stay up',
        clientLine2: 'New flows read fresh KV',
        gatesTitle: 'Edge Defense Gates',
        gate1: '1. Reads latest KV policy',
        gate2: '2. sub_token rotatable',
        gate3: '3. Firewall always armed',
        localTitle: '127.0.0.1:8787',
        localLine1: 'Wrangler / Scoped Token',
        localLine2: 'One-way write from host',
        kvTitle: 'Workers KV Hot Config',
        kvLine1: 'Writes meta config JSON',
        kvLine2: '15s TTL + instant purge',
        rtTitle: 'cfcat Runtime',
        rtLine1: 'Zero-redeploy sync',
        rtLine2: 'ProxyIP & kill-switch',
        outTitle: 'Verified Outbound',
        outLine1: 'New residential ProxyIP',
        outLine2: 'SOCKS5 v4+v6 / HTTP',
        decoyTitle: 'Decoy / 403 Drop',
        decoyLine1: 'Standby (armed)',
      },
    },
    abuse: {
      zh: {
        badge: '已拦截公开滥用 / 0 出站连接 / 0 KV 消耗',
        path: '陌生扫描器 / 错路径 / 错 UUID / SSRF -> 边缘防线拦截 -> 直接返回伪装页 / 403',
        summary:
          '未命中随机路径、错误 UUID 达 5 次触发 15 分钟 IP 封禁、或尝试访问 169.254.169.254 与 SMTP 25 端口的流量，在进入出站拨号前即被截断，保护账号免于封禁。',
        clientTitle: '陌生扫描器',
        clientLine1: '探测 / 与 /admin 路径',
        clientLine2: '尝试 SSRF 与 SMTP :25',
        gatesTitle: '边缘三道防御门（阻断）',
        gate1: '1. 错路径或总闸关 [拦截]',
        gate2: '2. 5次错UUID封15m [拦截]',
        gate3: '3. 内网与SMTP端口 [拦截]',
        localTitle: '127.0.0.1:8787',
        localLine1: '公网完全不可达',
        localLine2: '仅本机回环监听',
        kvTitle: 'Workers KV 保护',
        kvLine1: '封禁期内 0 KV 读取',
        kvLine2: '避免配额被恶意刷爆',
        rtTitle: 'cfcat 运行时',
        rtLine1: '未分配出站套接字',
        rtLine2: '0 sockets dialed',
        outTitle: '受控出站目标',
        outLine1: '完全隔离未触达',
        outLine2: '0 TCP / 0 UDP',
        decoyTitle: '伪装页 / 403 / 429',
        decoyLine1: '0 sockets / 0 KV',
      },
      en: {
        badge: 'Abuse blocked / 0 outbound sockets / 0 KV reads',
        path: 'Scanner / Wrong path / Bad UUID / SSRF -> Edge Gates BLOCK -> Decoy / 403 Drop',
        summary:
          'Mismatched paths, 5 invalid UUID attempts (15m IP ban), or probes targeting 169.254.169.254 and SMTP port 25 terminate before dialing any socket, protecting your account quota.',
        clientTitle: 'Abuse Scanner',
        clientLine1: 'Probes / or bad UUID',
        clientLine2: 'SSRF 169.254 / SMTP :25',
        gatesTitle: 'Edge Defense Gates (BLOCK)',
        gate1: '1. Bad path / off [DENY]',
        gate2: '2. 5 bad UUIDs -> [BAN]',
        gate3: '3. SSRF / SMTP    [DENY]',
        localTitle: '127.0.0.1:8787',
        localLine1: 'Unreachable from web',
        localLine2: 'Loopback-only listener',
        kvTitle: 'Workers KV Shield',
        kvLine1: '0 KV reads during IP ban',
        kvLine2: 'Protects account quota',
        rtTitle: 'cfcat Runtime',
        rtLine1: 'No socket allocated',
        rtLine2: 'Isolate untouched',
        outTitle: 'Verified Outbound',
        outLine1: 'Never reached',
        outLine2: '0 TCP / 0 UDP',
        decoyTitle: 'Decoy / 403 / 429',
        decoyLine1: '0 sockets / 0 KV',
      },
    },
  };

  let currentLang = 'zh';
  let currentScenario = 'owner';

  const header = document.getElementById('site-header');
  const flowStage = document.getElementById('flow-stage');
  const flowTabs = Array.from(document.querySelectorAll('[data-flow]'));
  const langButtons = Array.from(document.querySelectorAll('[data-lang]'));
  const filterButtons = Array.from(document.querySelectorAll('[data-filter]'));
  const defenseRows = Array.from(document.querySelectorAll('#defense-tbody tr'));
  const ledgerCount = document.getElementById('ledger-count');
  const deployTabs = Array.from(document.querySelectorAll('[data-deploy]'));
  const deployPanels = Array.from(document.querySelectorAll('.deploy-panel'));
  const subTabs = Array.from(document.querySelectorAll('[data-subtab]'));
  const subPanels = Array.from(document.querySelectorAll('.sub-panel'));
  const copyButtons = Array.from(document.querySelectorAll('.copy-btn, .copy-inline-btn'));
  const checkInputs = Array.from(document.querySelectorAll('.check-input'));
  const checklistProgress = document.getElementById('checklist-progress');

  function setText(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
  }

  function renderFlowScenario(scenario) {
    currentScenario = scenario;
    if (flowStage) {
      flowStage.setAttribute('data-scenario', scenario);
    }

    flowTabs.forEach((btn) => {
      const selected = btn.getAttribute('data-flow') === scenario;
      btn.setAttribute('aria-selected', selected ? 'true' : 'false');
    });

    const data = FLOW_SCENARIOS[scenario][currentLang];
    setText('flow-code-badge', data.badge);
    setText('flow-trace-path', data.path);
    setText('flow-trace-summary', data.summary);
    setText('svg-client-title', data.clientTitle);
    setText('svg-client-line1', data.clientLine1);
    setText('svg-client-line2', data.clientLine2);
    setText('svg-gates-title', data.gatesTitle);
    setText('svg-gate-1', data.gate1);
    setText('svg-gate-2', data.gate2);
    setText('svg-gate-3', data.gate3);
    setText('svg-local-title', data.localTitle);
    setText('svg-local-line1', data.localLine1);
    setText('svg-local-line2', data.localLine2);
    setText('svg-kv-title', data.kvTitle);
    setText('svg-kv-line1', data.kvLine1);
    setText('svg-kv-line2', data.kvLine2);
    setText('svg-rt-title', data.rtTitle);
    setText('svg-rt-line1', data.rtLine1);
    setText('svg-rt-line2', data.rtLine2);
    setText('svg-out-title', data.outTitle);
    setText('svg-out-line1', data.outLine1);
    setText('svg-out-line2', data.outLine2);
    setText('svg-decoy-title', data.decoyTitle);
    setText('svg-decoy-line1', data.decoyLine1);
  }

  function applyLanguage(lang) {
    currentLang = lang === 'en' ? 'en' : 'zh';
    document.documentElement.lang = currentLang === 'en' ? 'en' : 'zh-CN';
    document.title = I18N[currentLang]['meta.title'];

    langButtons.forEach((btn) => {
      const active = btn.getAttribute('data-lang') === currentLang;
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    });

    const dict = I18N[currentLang];
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      if (key && Object.prototype.hasOwnProperty.call(dict, key)) {
        el.textContent = dict[key];
      }
    });

    copyButtons.forEach((btn) => {
      if (btn.getAttribute('data-copied') === 'true') {
        btn.textContent = dict['btn.copied'];
      } else {
        btn.textContent = dict['btn.copy'];
      }
    });

    renderFlowScenario(currentScenario);
  }

  function applyDefenseFilter(category) {
    filterButtons.forEach((btn) => {
      btn.setAttribute('aria-selected', btn.getAttribute('data-filter') === category ? 'true' : 'false');
    });

    let visible = 0;
    defenseRows.forEach((row) => {
      const match = category === 'all' || row.getAttribute('data-cat') === category;
      row.hidden = !match;
      if (match) visible += 1;
    });

    if (ledgerCount) {
      ledgerCount.textContent = `${visible} / ${defenseRows.length}`;
    }
  }

  function selectDeployTab(targetKey) {
    deployTabs.forEach((tab) => {
      const active = tab.getAttribute('data-deploy') === targetKey;
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
    });

    deployPanels.forEach((panel) => {
      panel.hidden = panel.id !== `panel-deploy-${targetKey}`;
    });
  }

  function selectSubTab(targetKey) {
    subTabs.forEach((tab) => {
      const active = tab.getAttribute('data-subtab') === targetKey;
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
    });

    subPanels.forEach((panel) => {
      panel.hidden = panel.id !== `panel-sub-${targetKey}`;
    });
  }

  function updateChecklistProgress() {
    const checked = checkInputs.filter((input) => input.checked).length;
    if (checklistProgress) {
      checklistProgress.textContent = `${checked} / ${checkInputs.length}`;
    }
  }

  function syncHeaderScroll() {
    if (!header) return;
    header.setAttribute('data-scrolled', window.scrollY > 12 ? 'true' : 'false');
  }

  async function copyCommand(btn) {
    const targetId = btn.getAttribute('data-copy-target');
    const codeEl = targetId ? document.getElementById(targetId) : null;
    if (!codeEl) return;

    const text = (codeEl.textContent || '').trim();
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const helper = document.createElement('textarea');
        helper.value = text;
        helper.setAttribute('readonly', '');
        helper.style.position = 'absolute';
        helper.style.left = '-9999px';
        document.body.appendChild(helper);
        helper.select();
        document.execCommand('copy');
        document.body.removeChild(helper);
      }

      btn.setAttribute('data-copied', 'true');
      btn.textContent = I18N[currentLang]['btn.copied'];
      window.setTimeout(() => {
        btn.setAttribute('data-copied', 'false');
        btn.textContent = I18N[currentLang]['btn.copy'];
      }, 1600);
    } catch {
      // Ignore clipboard permission errors in restricted contexts
    }
  }

  function renderStatsNumbers(pv, uv) {
    setText('stat-pv', typeof pv === 'number' ? pv.toLocaleString('en-US') : '--');
    setText('stat-uv', typeof uv === 'number' ? uv.toLocaleString('en-US') : '--');
  }

  async function initSiteStats() {
    try {
      let res = await fetch('/api/stats', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { accept: 'application/json' },
      });
      if (!res.ok) {
        res = await fetch('/api/stats', {
          method: 'GET',
          credentials: 'same-origin',
          headers: { accept: 'application/json' },
        });
      }
      if (!res.ok) return;
      const data = await res.json();
      if (data && data.ok && typeof data.pv === 'number' && typeof data.uv === 'number') {
        renderStatsNumbers(data.pv, data.uv);
      }
    } catch {
      // Leave graceful fallback '--' when served without Workers API
    }
  }

  flowTabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      const scenario = btn.getAttribute('data-flow');
      if (scenario && Object.prototype.hasOwnProperty.call(FLOW_SCENARIOS, scenario)) {
        renderFlowScenario(scenario);
      }
    });
  });

  langButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      applyLanguage(btn.getAttribute('data-lang') || 'zh');
    });
  });

  filterButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      applyDefenseFilter(btn.getAttribute('data-filter') || 'all');
    });
  });

  deployTabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.getAttribute('data-deploy');
      if (key) selectDeployTab(key);
    });
  });

  subTabs.forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.getAttribute('data-subtab');
      if (key) selectSubTab(key);
    });
  });

  copyButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      void copyCommand(btn);
    });
  });

  checkInputs.forEach((input) => {
    input.addEventListener('change', updateChecklistProgress);
  });

  window.addEventListener('scroll', syncHeaderScroll, { passive: true });

  syncHeaderScroll();
  applyLanguage('zh');
  applyDefenseFilter('all');
  selectDeployTab('pages');
  selectSubTab('desktop');
  updateChecklistProgress();
  void initSiteStats();
})();
