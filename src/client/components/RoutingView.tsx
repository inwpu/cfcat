import React, { useEffect, useState } from 'react';
import { Loader2, RefreshCw } from 'lucide-react';
import type { ActiveDeployment, DomainHealthReport } from '../../shared/types.ts';
import { bindDomainApi, checkDomainHealthApi, updateKvConfigApi } from '../lib/api.ts';
import { useLang } from '../lib/i18n.tsx';

interface RoutingViewProps {
  deployment: ActiveDeployment | null;
  token: string;
  onUpdateDeployment: (next: ActiveDeployment) => void;
  onOpenHunter: () => void;
}

function generateClientSubToken(length = 24): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

function formatStringList(list?: string[]): string {
  return Array.isArray(list) ? list.join(', ') : '';
}

function parseListText(raw: string, upper = false): string[] {
  return raw
    .split(/[\s,;\n]+/)
    .map((s) => (upper ? s.trim().toUpperCase() : s.trim()))
    .filter(Boolean);
}

export const RoutingView: React.FC<RoutingViewProps> = ({
  deployment,
  token,
  onUpdateDeployment,
  onOpenHunter,
}) => {
  const { t } = useLang();

  const [proxyIp, setProxyIp] = useState(deployment?.proxyIp || '');
  const [outboundProxy, setOutboundProxy] = useState(deployment?.outboundProxy || '');
  const [wsPath, setWsPath] = useState(deployment?.wsPath || '/');
  const [strictWsPath, setStrictWsPath] = useState(Boolean(deployment?.strictWsPath));
  const [disguiseUrl, setDisguiseUrl] = useState(deployment?.disguiseUrl || '');
  const [nodePrefix, setNodePrefix] = useState(deployment?.nodePrefix || 'CFcat');
  const [echEnabled, setEchEnabled] = useState(deployment?.ech.enabled ?? true);

  // Owner-only anti-abuse protection state
  const [tunnelEnabled, setTunnelEnabled] = useState(deployment?.tunnelEnabled !== false);
  const [subEnabled, setSubEnabled] = useState(deployment?.subEnabled !== false);
  const [subToken, setSubToken] = useState(deployment?.subToken || '');
  const [adminPath, setAdminPath] = useState(deployment?.adminPath || deployment?.subscription.adminPath || '/admin');
  const [allowedCountriesText, setAllowedCountriesText] = useState(
    formatStringList(deployment?.allowedCountries ?? deployment?.ownerPolicy?.allowed_countries)
  );
  const [allowedIpsText, setAllowedIpsText] = useState(
    formatStringList(deployment?.allowedIps ?? deployment?.ownerPolicy?.allowed_ips)
  );

  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState('');
  const [saveErr, setSaveErr] = useState('');

  // Custom domain & SNI/ECH health state
  const [domainInput, setDomainInput] = useState('');
  const [binding, setBinding] = useState(false);
  const [bindErr, setBindErr] = useState('');
  const [healthHost, setHealthHost] = useState(deployment?.activeHost || '');
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [healthReport, setHealthReport] = useState<DomainHealthReport | null>(
    deployment?.domainBinding?.domainHealth || null
  );

  useEffect(() => {
    if (!deployment) return;
    setProxyIp(deployment.proxyIp);
    setOutboundProxy(deployment.outboundProxy);
    setWsPath(deployment.wsPath);
    setStrictWsPath(deployment.strictWsPath);
    setDisguiseUrl(deployment.disguiseUrl);
    setNodePrefix(deployment.nodePrefix);
    setEchEnabled(deployment.ech.enabled);
    setTunnelEnabled(deployment.tunnelEnabled !== false);
    setSubEnabled(deployment.subEnabled !== false);
    setSubToken(deployment.subToken || '');
    setAdminPath(deployment.adminPath || deployment.subscription.adminPath || '/admin');
    setAllowedCountriesText(
      formatStringList(deployment.allowedCountries ?? deployment.ownerPolicy?.allowed_countries)
    );
    setAllowedIpsText(
      formatStringList(deployment.allowedIps ?? deployment.ownerPolicy?.allowed_ips)
    );
    setHealthHost(deployment.activeHost);
  }, [deployment]);

  async function handleSaveKv(e: React.FormEvent) {
    e.preventDefault();
    if (!deployment) return;
    setSaveErr('');
    setSaveMsg('');
    setSaving(true);
    try {
      const useWrangler = deployment.mode === 'wrangler';
      if (!useWrangler && !token.trim()) {
        throw new Error(
          t(
            '请先在部署页填入 API Token，或直接使用边缘管理后台修改。',
            'API Token required for REST KV update, or edit directly via the edge admin console.'
          )
        );
      }
      const nextAllowedCountries = parseListText(allowedCountriesText, true);
      const nextAllowedIps = parseListText(allowedIpsText, false);
      const res = await updateKvConfigApi({
        useWrangler,
        token: useWrangler ? undefined : token,
        accountId: deployment.accountId,
        projectName: deployment.projectName,
        kvNamespaceId: deployment.kvNamespaceId,
        host: deployment.activeHost,
        proxyIp,
        outboundProxy,
        wsPath,
        strictWsPath,
        disguiseUrl,
        nodePrefix,
        tunnelEnabled,
        subEnabled,
        subToken: subToken.trim(),
        adminPath: adminPath.trim() || '/admin',
        allowedCountries: nextAllowedCountries,
        allowedIps: nextAllowedIps,
        ech: { enabled: echEnabled },
      });
      const resolvedAdminPath = res.subscription.adminPath || adminPath.trim() || '/admin';
      const resolvedSubToken = subToken.trim() || undefined;
      onUpdateDeployment({
        ...deployment,
        kvNamespaceId: res.kvNamespaceId,
        proxyIp,
        outboundProxy,
        wsPath,
        strictWsPath,
        disguiseUrl,
        nodePrefix,
        tunnelEnabled,
        subEnabled,
        subToken: resolvedSubToken,
        adminPath: resolvedAdminPath,
        allowedCountries: nextAllowedCountries,
        allowedIps: nextAllowedIps,
        ownerPolicy: {
          ...deployment.ownerPolicy,
          allowed_countries: nextAllowedCountries,
          allowed_ips: nextAllowedIps,
        },
        ech: { ...deployment.ech, enabled: echEnabled },
        subscription: res.subscription,
      });
      setSaveMsg(
        t(
          '已直接热写入 Workers KV（零重部署），边缘节点将在 15 秒缓存周期内或下次刷新立即生效。',
          'Written directly to Workers KV with zero redeployment. Active immediately after cache TTL (15s).'
        )
      );
    } catch (err) {
      setSaveErr(err instanceof Error ? err.message : t('热更新失败', 'KV update failed'));
    } finally {
      setSaving(false);
    }
  }

  async function handleBindDomain(e: React.FormEvent) {
    e.preventDefault();
    if (!deployment || !domainInput.trim()) return;
    setBindErr('');
    setBinding(true);
    try {
      const res = await bindDomainApi({
        token,
        accountId: deployment.accountId,
        projectName: deployment.projectName,
        pagesDevDomain: deployment.defaultHost,
        hostname: domainInput.trim(),
        kvNamespaceId: deployment.kvNamespaceId,
        uuid: deployment.uuid,
        subToken: deployment.subToken,
        adminPath: deployment.adminPath,
        wsPath: deployment.wsPath,
        nodePrefix: deployment.nodePrefix,
        ech: deployment.ech,
      });
      setHealthReport(res.domainBinding.domainHealth || null);
      onUpdateDeployment({
        ...deployment,
        activeHost: res.domainBinding.bound ? res.domainBinding.hostname : deployment.activeHost,
        domainBinding: res.domainBinding,
        subscription: res.subscription || deployment.subscription,
      });
    } catch (err) {
      setBindErr(err instanceof Error ? err.message : t('绑定失败', 'Domain bind failed'));
    } finally {
      setBinding(false);
    }
  }

  async function handleCheckHealth(retryValidation = false) {
    if (!healthHost.trim()) return;
    setCheckingHealth(true);
    try {
      const report = await checkDomainHealthApi({
        host: healthHost.trim(),
        token: token || undefined,
        accountId: deployment?.accountId || undefined,
        projectName: deployment?.projectName || undefined,
        retryValidation,
      });
      setHealthReport(report);
    } catch (err) {
      setBindErr(err instanceof Error ? err.message : t('诊断失败', 'Health check failed'));
    } finally {
      setCheckingHealth(false);
    }
  }

  return (
    <section
      style={{
        background: 'var(--bg-surface)',
        border: '1px solid var(--border-hairline)',
        padding: '28px',
      }}
    >
      <h2 className="t-heading">{t('Workers KV 热更新与出站路由', 'Live Workers KV & outbound routing')}</h2>
      <p className="t-body" style={{ color: 'var(--ink-secondary)', marginTop: '8px', marginBottom: '22px', maxWidth: '64ch' }}>
        {t(
          '修改 ProxyIP、SOCKS5/HTTP 全流量落地、WebSocket 路径或 ECH 选项均直接写入 Workers KV，绝不重复触发部署以规避平台风控。',
          'All ProxyIP, SOCKS5/HTTP outbound, WebSocket path, and ECH edits write straight to Workers KV without triggering platform redeployments.'
        )}
      </p>

      {!deployment || !deployment.kvNamespaceId ? (
        <div className="cf-notice" style={{ marginBottom: '24px' }}>
          {t(
            '当前尚未加载绑定 KV 的实例。请先在「部署与托管」完成一次部署或从已有项目恢复；如仅做域名 SNI / ECH 诊断，可直接使用下方检测工具。',
            'No KV-backed instance active yet. Deploy or recover an instance first, or run standalone SNI/ECH diagnostics below.'
          )}
        </div>
      ) : (
        <form onSubmit={handleSaveKv} style={{ paddingBottom: '24px', borderBottom: '1px solid var(--border-hairline)', marginBottom: '24px' }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px', marginBottom: '16px' }}>
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                <label htmlFor="kv-proxyip" className="t-meta" style={{ fontWeight: 500 }}>
                  {t('ProxyIP 借道池 (对套 CF 站点生效)', 'ProxyIP fallback pool')}
                </label>
                <button
                  type="button"
                  onClick={onOpenHunter}
                  className="t-meta"
                  style={{ border: 0, background: 'transparent', color: 'var(--accent)', cursor: 'pointer', padding: 0, fontWeight: 500 }}
                >
                  {t('从淘池挑选', 'Pick from hunter')}
                </button>
              </div>
              <input
                id="kv-proxyip"
                className="cf-input font-mono-num"
                value={proxyIp}
                onChange={(e) => setProxyIp(e.target.value)}
                placeholder="1.2.3.4:443, 5.6.7.8:443"
              />
            </div>

            <div>
              <label htmlFor="kv-outbound" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                {t('全流量链式出站 (SOCKS5 / HTTP)', 'Full-traffic SOCKS5 / HTTP')}
              </label>
              <input
                id="kv-outbound"
                className="cf-input font-mono-num"
                value={outboundProxy}
                onChange={(e) => setOutboundProxy(e.target.value)}
                placeholder="socks5://user:pass@host:1080"
              />
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '16px', marginBottom: '16px' }}>
            <div>
              <label htmlFor="kv-wspath" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                {t('WebSocket 路径', 'WebSocket path')}
              </label>
              <input
                id="kv-wspath"
                className="cf-input font-mono-num"
                value={wsPath}
                onChange={(e) => setWsPath(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="kv-prefix" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                {t('节点前缀', 'Node prefix')}
              </label>
              <input
                id="kv-prefix"
                className="cf-input"
                value={nodePrefix}
                onChange={(e) => setNodePrefix(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="kv-disguise" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                {t('伪装反代 URL (可选)', 'Camouflage URL')}
              </label>
              <input
                id="kv-disguise"
                className="cf-input font-mono-num"
                value={disguiseUrl}
                onChange={(e) => setDisguiseUrl(e.target.value)}
                placeholder="https://example.com"
              />
            </div>
          </div>

          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '20px', marginBottom: '18px' }} className="t-meta">
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
              <input type="checkbox" checked={echEnabled} onChange={(e) => setEchEnabled(e.target.checked)} />
              <span>{t('订阅启用 ECH 配置', 'Include ECH in subscriptions')}</span>
            </label>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
              <input type="checkbox" checked={strictWsPath} onChange={(e) => setStrictWsPath(e.target.checked)} />
              <span>{t('严格匹配 WebSocket 路径', 'Enforce strict WS path')}</span>
            </label>
          </div>

          {/* Owner-Only Anti-Abuse Controls */}
          <div
            style={{
              borderTop: '1px solid var(--border-hairline)',
              paddingTop: '18px',
              marginBottom: '18px',
            }}
          >
            <div className="t-body" style={{ fontWeight: 600, marginBottom: '4px' }}>
              {t('个人防滥用与访问控制', 'Owner-only protection controls')}
            </div>
            <p className="t-meta" style={{ color: 'var(--ink-secondary)', marginTop: 0, marginBottom: '14px', maxWidth: '64ch' }}>
              {t(
                '导入设备后可关闭 /sub 订阅锁或轮换订阅令牌；需要临时停服时可一键关闭隧道总开关，并支持按国家码与源 IP 白名单限制访问。',
                'Lock /sub or rotate the subscription token after importing to your devices. Pause all WebSocket traffic instantly with the master kill-switch, or restrict access by country and IP allowlists.'
              )}
            </p>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '20px', marginBottom: '16px' }} className="t-meta">
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={tunnelEnabled}
                  onChange={(e) => setTunnelEnabled(e.target.checked)}
                />
                <span style={{ fontWeight: 500, color: tunnelEnabled ? 'var(--ink-primary)' : 'var(--status-err)' }}>
                  {tunnelEnabled
                    ? t('隧道总开关：已开启', 'Master tunnel switch: active')
                    : t('隧道总开关：已熔断暂停', 'Master tunnel switch: paused')}
                </span>
              </label>

              <label style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={subEnabled}
                  onChange={(e) => setSubEnabled(e.target.checked)}
                />
                <span style={{ fontWeight: 500, color: subEnabled ? 'var(--ink-primary)' : 'var(--status-warn)' }}>
                  {subEnabled
                    ? t('订阅接口 /sub：允许拉取', 'Subscription /sub: open')
                    : t('订阅接口 /sub：已锁定关闭', 'Subscription /sub: locked')}
                </span>
              </label>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px', marginBottom: '16px' }}>
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                  <label htmlFor="kv-sub-token" className="t-meta" style={{ fontWeight: 500 }}>
                    {t('独立订阅令牌 (sub_token)', 'Revocable subscription token')}
                  </label>
                  <button
                    type="button"
                    onClick={() => setSubToken(generateClientSubToken(24))}
                    className="t-meta"
                    style={{ border: 0, background: 'transparent', color: 'var(--accent)', cursor: 'pointer', padding: 0, fontWeight: 500 }}
                  >
                    {t('随机轮换', 'Rotate token')}
                  </button>
                </div>
                <input
                  id="kv-sub-token"
                  className="cf-input font-mono-num"
                  value={subToken}
                  onChange={(e) => setSubToken(e.target.value)}
                  placeholder={t('独立令牌（留空则回退 UUID）', 'Dedicated token (decoupled from UUID)')}
                />
              </div>

              <div>
                <label htmlFor="kv-admin-path" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                  {t('隐藏边缘管理路径 (admin_path)', 'Secret edge admin path')}
                </label>
                <input
                  id="kv-admin-path"
                  className="cf-input font-mono-num"
                  value={adminPath}
                  onChange={(e) => setAdminPath(e.target.value)}
                  placeholder="/ctl-a1b2c3d4"
                />
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px' }}>
              <div>
                <label htmlFor="kv-countries" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                  {t('允许国家/地区代码 (留空不限)', 'Allowed countries (blank = any)')}
                </label>
                <input
                  id="kv-countries"
                  className="cf-input font-mono-num"
                  value={allowedCountriesText}
                  onChange={(e) => setAllowedCountriesText(e.target.value)}
                  placeholder="CN, HK"
                />
              </div>

              <div>
                <label htmlFor="kv-ips" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                  {t('允许源 IP / 网段前缀 (留空不限)', 'Allowed source IPs / prefixes (blank = any)')}
                </label>
                <input
                  id="kv-ips"
                  className="cf-input font-mono-num"
                  value={allowedIpsText}
                  onChange={(e) => setAllowedIpsText(e.target.value)}
                  placeholder="203.0.113.10, 203.0.113.0/24"
                />
              </div>
            </div>
          </div>

          {saveErr && <div className="cf-notice cf-notice-err" style={{ marginBottom: '14px' }}>{saveErr}</div>}
          {saveMsg && <div className="cf-notice cf-notice-ok" style={{ marginBottom: '14px' }}>{saveMsg}</div>}

          <button type="submit" className="cf-btn-primary" disabled={saving}>
            {saving && <Loader2 size={15} className="animate-spin" />}
            {saving ? t('正在热写入 KV...', 'Writing to KV...') : t('热写入 Workers KV', 'Write to Workers KV')}
          </button>
        </form>
      )}

      {/* Custom Domain Binding (Pages) + SNI / ECH Health Diagnostic */}
      <h2 className="t-heading" style={{ marginBottom: '8px' }}>
        {t('域名绑定与 SNI / ECH 可达性诊断', 'Custom domain & SNI / ECH diagnostics')}
      </h2>
      <p className="t-meta" style={{ color: 'var(--ink-secondary)', marginTop: 0, marginBottom: '16px', maxWidth: '64ch' }}>
        {t(
          '实测当前网络对目标域名明文 SNI 与 cloudflare-ech.com 的 TLS 连通性，区分证书签发中与本地 SNI 阻断。',
          'Probes plain SNI against cloudflare-ech.com over a Cloudflare Anycast IP to separate SSL provisioning from local SNI resets.'
        )}
      </p>

      {deployment?.mode === 'api-pages' && (
        <form onSubmit={handleBindDomain} style={{ display: 'flex', flexWrap: 'wrap', gap: '10px', marginBottom: '16px' }}>
          <input
            className="cf-input font-mono-num"
            style={{ flex: '1 1 240px' }}
            value={domainInput}
            onChange={(e) => setDomainInput(e.target.value)}
            placeholder="node.example.com"
          />
          <button type="submit" className="cf-btn-secondary" disabled={binding || !token.trim()}>
            {binding ? t('绑定中...', 'Binding...') : t('自动绑定域名并配 CNAME', 'Bind domain & CNAME')}
          </button>
        </form>
      )}

      {deployment?.domainBinding?.status === 'pending_ns' &&
        (deployment.domainBinding.nameServers?.length ?? 0) > 0 && (
          <div className="cf-notice cf-notice-warn" style={{ marginBottom: '16px' }}>
            <div style={{ fontWeight: 600, marginBottom: '6px' }}>
              {t('请将域名 NS 记录指向以下两台 Cloudflare 名称服务器：', 'Point your registrar nameservers to:')}
            </div>
            <div className="font-mono-num">
              {deployment.domainBinding.nameServers?.join(' , ')}
            </div>
          </div>
        )}

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px', marginBottom: '14px' }}>
        <input
          className="cf-input font-mono-num"
          style={{ flex: '1 1 240px' }}
          value={healthHost}
          onChange={(e) => setHealthHost(e.target.value)}
          placeholder="cfcat.example.workers.dev"
        />
        <button
          type="button"
          className="cf-btn-secondary"
          disabled={checkingHealth || !healthHost.trim()}
          onClick={() => handleCheckHealth(true)}
        >
          <RefreshCw size={14} className={checkingHealth ? 'animate-spin' : ''} />
          {checkingHealth ? t('诊断中...', 'Probing...') : t('检测 TLS / SNI / ECH', 'Check TLS / SNI / ECH')}
        </button>
      </div>

      {bindErr && <div className="cf-notice cf-notice-err" style={{ marginBottom: '12px' }}>{bindErr}</div>}

      {healthReport && (
        <div
          className={`cf-notice ${
            healthReport.readyState === 'ready'
              ? 'cf-notice-ok'
              : healthReport.readyState === 'sni_blocked' || healthReport.readyState === 'ssl_pending'
                ? 'cf-notice-warn'
                : ''
          }`}
        >
          <div style={{ fontWeight: 600 }}>{healthReport.headline}</div>
          <div style={{ marginTop: '4px' }}>{healthReport.detail}</div>
          <div className="font-mono-num" style={{ marginTop: '6px', opacity: 0.9 }}>
            host={healthReport.host} | cfStatus={healthReport.cfStatus} | plainTLS={String(healthReport.tlsReachable)} | echPath={String(healthReport.echReady)}
          </div>
        </div>
      )}
    </section>
  );
};
