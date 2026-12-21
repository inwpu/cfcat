import React, { useEffect, useState } from 'react';
import { ExternalLink, Eye, EyeOff, Loader2, RefreshCw } from 'lucide-react';
import type { ActiveDeployment } from '../../shared/types.ts';
import {
  buildPrefilledTokenUrl,
  deployTokenApi,
  deployWranglerApi,
  getWranglerStatusApi,
  recoverProjectApi,
  type TokenInspectionData,
  verifyTokenApi,
  type WranglerStatusData,
} from '../lib/api.ts';
import { useLang } from '../lib/i18n.tsx';

interface DeployViewProps {
  token: string;
  onTokenChange: (t: string) => void;
  prefilledProxyIp: string;
  onDeployed: (dep: ActiveDeployment) => void;
  onOpenHunter: () => void;
}

export const DeployView: React.FC<DeployViewProps> = ({
  token,
  onTokenChange,
  prefilledProxyIp,
  onDeployed,
  onOpenHunter,
}) => {
  const { t } = useLang();
  const [authMode, setAuthMode] = useState<'wrangler' | 'token'>('wrangler');

  // Wrangler local session state
  const [wrangler, setWrangler] = useState<WranglerStatusData | null>(null);
  const [loadingWrangler, setLoadingWrangler] = useState(true);

  // Scoped API Token state
  const [showToken, setShowToken] = useState(false);
  const [includeDns, setIncludeDns] = useState(true);
  const [includeWorkers, setIncludeWorkers] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [inspected, setInspected] = useState<TokenInspectionData | null>(null);
  const [selectedAccountId, setSelectedAccountId] = useState('');
  const [apiTarget, setApiTarget] = useState<'worker' | 'pages'>('pages');
  const [recoveringName, setRecoveringName] = useState('');

  // Shared deployment parameters (owner-only secure defaults)
  const [projectName, setProjectName] = useState('cfcat');
  const [proxyIp, setProxyIp] = useState(prefilledProxyIp);
  const [outboundProxy, setOutboundProxy] = useState('');
  const [customDomain, setCustomDomain] = useState('');
  const [wsPath, setWsPath] = useState('');
  const [strictWsPath, setStrictWsPath] = useState(true);
  const [disguiseUrl, setDisguiseUrl] = useState('');
  const [nodePrefix, setNodePrefix] = useState('CFcat');
  const [echEnabled, setEchEnabled] = useState(true);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [customUuid, setCustomUuid] = useState('');
  const [adminPassword, setAdminPassword] = useState('');
  const [adminPath, setAdminPath] = useState('');
  const [subToken, setSubToken] = useState('');

  const [deploying, setDeploying] = useState(false);
  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');

  useEffect(() => {
    if (prefilledProxyIp) setProxyIp(prefilledProxyIp);
  }, [prefilledProxyIp]);

  async function refreshWrangler(force = false) {
    setLoadingWrangler(true);
    try {
      const st = await getWranglerStatusApi(force);
      setWrangler(st);
      if (st.localWorkerName) setProjectName(st.localWorkerName);
      if (!st.authenticated) setAuthMode('token');
    } catch {
      setWrangler(null);
      setAuthMode('token');
    } finally {
      setLoadingWrangler(false);
    }
  }

  useEffect(() => {
    void refreshWrangler();
  }, []);

  async function handleVerifyToken(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setVerifying(true);
    try {
      const data = await verifyTokenApi(token);
      setInspected(data);
      setSelectedAccountId(data.defaultAccountId);
      if (data.canManagePages) setApiTarget('pages');
      else if (data.canManageWorkers) setApiTarget('worker');
    } catch (err) {
      setError(err instanceof Error ? err.message : t('验证失败', 'Verification failed'));
    } finally {
      setVerifying(false);
    }
  }

  async function handleRecover(target: 'worker' | 'pages', name: string) {
    if (!inspected) return;
    setError('');
    setRecoveringName(name);
    try {
      const dep = await recoverProjectApi({
        token,
        accountId: selectedAccountId || inspected.defaultAccountId,
        target,
        projectName: name,
      });
      setSuccessMsg(t(`已无损恢复实例 ${name}`, `Recovered ${name} from KV without redeploying`));
      onDeployed(dep);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('恢复失败', 'Recovery failed'));
    } finally {
      setRecoveringName('');
    }
  }

  async function handleDeploy(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setSuccessMsg('');
    setDeploying(true);
    try {
      let dep: ActiveDeployment;
      if (authMode === 'wrangler') {
        dep = await deployWranglerApi({
          workerName: projectName,
          uuid: customUuid.trim() || undefined,
          adminPassword: adminPassword.trim() || undefined,
          adminPath: adminPath.trim() || undefined,
          subToken: subToken.trim() || undefined,
          wsPath: wsPath.trim() || undefined,
          strictWsPath,
          proxyIp,
          outboundProxy,
          disguiseUrl,
          nodePrefix,
          ech: { enabled: echEnabled },
        });
      } else {
        dep = await deployTokenApi({
          token,
          accountId: selectedAccountId || inspected?.defaultAccountId,
          target: apiTarget,
          projectName,
          uuid: customUuid.trim() || undefined,
          adminPassword: adminPassword.trim() || undefined,
          adminPath: adminPath.trim() || undefined,
          subToken: subToken.trim() || undefined,
          wsPath: wsPath.trim() || undefined,
          strictWsPath,
          proxyIp,
          outboundProxy,
          disguiseUrl,
          nodePrefix,
          ech: { enabled: echEnabled },
          customDomain: apiTarget === 'pages' ? customDomain || undefined : undefined,
        });
      }
      setSuccessMsg(t(`已上线至 ${dep.activeHost}，后续变更请直接通过 KV 热更新`, `Live at ${dep.activeHost}. Use Live KV for future updates.`));
      onDeployed(dep);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('部署失败', 'Deployment failed'));
    } finally {
      setDeploying(false);
    }
  }

  const isGlobalKey = /^[a-f0-9]{37}$/.test(token.trim());
  const canDeployNow = authMode === 'wrangler' ? Boolean(wrangler?.authenticated) : Boolean(inspected);

  return (
    <section
      style={{
        background: 'var(--bg-surface)',
        border: '1px solid var(--border-hairline)',
        padding: '28px',
      }}
    >
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
        <h2 className="t-heading">{t('部署与托管控制', 'Deploy & host runtime')}</h2>

        <div className="cf-segmented" role="tablist" aria-label={t('认证方式', 'Authentication mode')}>
          <button
            type="button"
            role="tab"
            aria-selected={authMode === 'wrangler'}
            className="cf-segmented-item"
            onClick={() => {
              setAuthMode('wrangler');
              setError('');
            }}
          >
            {t('Wrangler 本地会话', 'Local Wrangler')}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={authMode === 'token'}
            className="cf-segmented-item"
            onClick={() => {
              setAuthMode('token');
              setError('');
            }}
          >
            {t('API Token 无状态编排', 'Scoped API Token')}
          </button>
        </div>
      </div>

      <p className="t-body" style={{ color: 'var(--ink-secondary)', marginTop: '8px', marginBottom: '22px', maxWidth: '64ch' }}>
        {authMode === 'wrangler'
          ? t(
              '直接复用本机已登录的 Wrangler OAuth 会话创建 KV 并部署自研 Edge Worker，无需手动申请或粘贴 API Token。',
              'Uses your authenticated local Wrangler session to provision Workers KV and deploy the self-contained Edge Worker with zero API Token handling.'
            )
          : t(
              '输入最小权限 Cloudflare API Token（仅驻留单次请求内存，绝不落盘），支持一键发布至 Workers 或 Pages (BLAKE3 Direct Upload)。',
              'Stateless Cloudflare REST API v4 orchestration held strictly in request memory. Deploys to Workers Scripts or Pages Direct Upload (BLAKE3).'
            )}
      </p>

      {/* Auth Panel */}
      {authMode === 'wrangler' ? (
        <div
          style={{
            background: 'var(--bg-recessed)',
            padding: '14px 16px',
            marginBottom: '22px',
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '12px',
          }}
        >
          <div className="t-meta">
            {loadingWrangler ? (
              <span style={{ color: 'var(--ink-secondary)' }}>{t('正在检测本机 Wrangler 会话...', 'Checking local Wrangler session...')}</span>
            ) : wrangler?.authenticated ? (
              <div>
                <span style={{ color: 'var(--status-ok)', fontWeight: 600 }}>
                  {t('Wrangler 已认证', 'Wrangler authenticated')}
                </span>
                <span style={{ color: 'var(--ink-secondary)', marginLeft: '10px' }}>
                  {wrangler.accountName || wrangler.accountId}
                </span>
                <span className="font-mono-num" style={{ color: 'var(--ink-secondary)', marginLeft: '10px' }}>
                  ({wrangler.kvNamespaces.length} KV)
                </span>
              </div>
            ) : (
              <span style={{ color: 'var(--status-warn)' }}>
                {t('未检测到本机 Wrangler 登录态，请先在终端运行 wrangler login 或切换为 API Token 模式。', 'Wrangler is not signed in locally. Run wrangler login or switch to Scoped API Token.')}
              </span>
            )}
          </div>
          <button type="button" className="cf-btn-secondary" onClick={() => refreshWrangler(true)} disabled={loadingWrangler}>
            <RefreshCw size={13} className={loadingWrangler ? 'animate-spin' : ''} />
            {t('重新检测', 'Refresh')}
          </button>
        </div>
      ) : (
        <div style={{ borderTop: '1px solid var(--border-hairline)', borderBottom: '1px solid var(--border-hairline)', padding: '18px 0', marginBottom: '22px' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '10px', marginBottom: '12px' }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px' }} className="t-meta">
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
                <input type="checkbox" checked={includeWorkers} onChange={(e) => setIncludeWorkers(e.target.checked)} />
                <span>Workers Scripts</span>
              </label>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
                <input type="checkbox" checked={includeDns} onChange={(e) => setIncludeDns(e.target.checked)} />
                <span>{t('Zone + DNS 域名权限', 'Zone & DNS permissions')}</span>
              </label>
            </div>
            <a
              href={buildPrefilledTokenUrl(includeDns, includeWorkers)}
              target="_blank"
              rel="noreferrer"
              className="t-meta"
              style={{ color: 'var(--accent)', fontWeight: 500, display: 'inline-flex', alignItems: 'center', gap: '4px', textDecoration: 'none' }}
            >
              {t('打开 Cloudflare 预填令牌页', 'Open Cloudflare prefilled token page')}
              <ExternalLink size={13} />
            </a>
          </div>

          <form onSubmit={handleVerifyToken} style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
            <div style={{ position: 'relative', flex: '1 1 280px' }}>
              <input
                type={showToken ? 'text' : 'password'}
                className="cf-input font-mono-num"
                value={token}
                onChange={(e) => {
                  onTokenChange(e.target.value);
                  setInspected(null);
                  setError('');
                }}
                placeholder={t('粘贴受限 API Token (拒绝 Global API Key)', 'Paste scoped Cloudflare API Token')}
                autoComplete="off"
                spellCheck={false}
                style={{ paddingRight: '38px' }}
              />
              <button
                type="button"
                onClick={() => setShowToken(!showToken)}
                aria-label={showToken ? 'Hide token' : 'Show token'}
                style={{
                  position: 'absolute',
                  right: '8px',
                  top: '50%',
                  transform: 'translateY(-50%)',
                  border: 0,
                  background: 'transparent',
                  color: 'var(--ink-secondary)',
                  cursor: 'pointer',
                  padding: '4px',
                }}
              >
                {showToken ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
            <button type="submit" className="cf-btn-secondary" disabled={verifying || !token.trim() || isGlobalKey} style={{ padding: '9px 16px' }}>
              {verifying ? t('校验中...', 'Verifying...') : t('校验权限', 'Verify token')}
            </button>
          </form>

          {isGlobalKey && (
            <div className="cf-notice cf-notice-err" style={{ marginTop: '10px' }}>
              {t('已拦截 37 位 Global API Key。请使用上方预填链接创建受限 API Token。', 'Global API Key blocked for safety. Use a scoped API Token.')}
            </div>
          )}

          {inspected && (
            <div style={{ marginTop: '14px' }}>
              <div className="cf-notice cf-notice-ok">
                {t(
                  `已连接 ${inspected.accounts[0]?.name} · Workers: ${inspected.canManageWorkers ? '可写' : '无'} · Pages: ${inspected.canManagePages ? '可写' : '无'} · DNS: ${inspected.canManageZones ? '可管' : '无'}`,
                  `Connected ${inspected.accounts[0]?.name} | Workers: ${inspected.canManageWorkers ? 'Write' : 'No'} | Pages: ${inspected.canManagePages ? 'Write' : 'No'} | DNS: ${inspected.canManageZones ? 'Yes' : 'No'}`
                )}
              </div>

              {inspected.existingProjects.length > 0 && (
                <div style={{ marginTop: '14px' }}>
                  <div className="t-meta" style={{ fontWeight: 600, marginBottom: '8px' }}>
                    {t('恢复账号下已有实例 (读取 KV，不触发重部署)', 'Recover existing instance from KV')}
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                    {inspected.existingProjects.slice(0, 8).map((p) => (
                      <button
                        key={`${p.target}:${p.name}`}
                        type="button"
                        className="cf-btn-secondary font-mono-num"
                        disabled={Boolean(recoveringName)}
                        onClick={() => handleRecover(p.target, p.name)}
                      >
                        {recoveringName === p.name && <Loader2 size={13} className="animate-spin" />}
                        {p.target === 'worker' ? 'W' : 'P'} / {p.name}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Deployment Configuration Form */}
      <form onSubmit={handleDeploy}>
        {authMode === 'token' && inspected && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px', marginBottom: '16px' }}>
            {inspected.accounts.length > 1 && (
              <div>
                <label htmlFor="cf-acct" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                  {t('Cloudflare 账户', 'Cloudflare account')}
                </label>
                <select
                  id="cf-acct"
                  className="cf-select"
                  value={selectedAccountId}
                  onChange={(e) => setSelectedAccountId(e.target.value)}
                >
                  {inspected.accounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div>
              <div className="t-meta" style={{ fontWeight: 500, marginBottom: '6px' }}>
                {t('托管目标', 'Deploy target')}
              </div>
              <div className="cf-segmented">
                <button
                  type="button"
                  aria-pressed={apiTarget === 'worker'}
                  disabled={!inspected.canManageWorkers}
                  className="cf-segmented-item"
                  onClick={() => setApiTarget('worker')}
                >
                  Workers Scripts
                </button>
                <button
                  type="button"
                  aria-pressed={apiTarget === 'pages'}
                  disabled={!inspected.canManagePages}
                  className="cf-segmented-item"
                  onClick={() => setApiTarget('pages')}
                >
                  Pages Direct Upload
                </button>
              </div>
            </div>
          </div>
        )}

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px', marginBottom: '16px' }}>
          <div>
            <label htmlFor="proj-name" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
              {t('服务名称 (Worker / Pages 名称)', 'Service name')}
            </label>
            <input
              id="proj-name"
              className="cf-input font-mono-num"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              placeholder="cfcat"
              required
            />
          </div>

          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
              <label htmlFor="deploy-proxyip" className="t-meta" style={{ fontWeight: 500 }}>
                {t('ProxyIP 借道池 (可选)', 'ProxyIP fallback (optional)')}
              </label>
              <button
                type="button"
                onClick={onOpenHunter}
                className="t-meta"
                style={{ border: 0, background: 'transparent', color: 'var(--accent)', cursor: 'pointer', padding: 0, fontWeight: 500 }}
              >
                {t('去淘家宽', 'Hunt residential')}
              </button>
            </div>
            <input
              id="deploy-proxyip"
              className="cf-input font-mono-num"
              value={proxyIp}
              onChange={(e) => setProxyIp(e.target.value)}
              placeholder="1.2.3.4:443, 5.6.7.8:443"
            />
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '16px', marginBottom: '16px' }}>
          <div>
            <label htmlFor="deploy-outbound" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
              {t('全流量链式出站 (SOCKS5 / HTTP，可选)', 'Full-traffic SOCKS5 / HTTP outbound')}
            </label>
            <input
              id="deploy-outbound"
              className="cf-input font-mono-num"
              value={outboundProxy}
              onChange={(e) => setOutboundProxy(e.target.value)}
              placeholder="socks5://user:pass@host:1080"
            />
          </div>

          {authMode === 'token' && apiTarget === 'pages' ? (
            <div>
              <label htmlFor="deploy-domain" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                {t('绑定自定义域名 (可选)', 'Custom domain (optional)')}
              </label>
              <input
                id="deploy-domain"
                className="cf-input font-mono-num"
                value={customDomain}
                onChange={(e) => setCustomDomain(e.target.value)}
                placeholder="node.example.com"
                disabled={Boolean(inspected && !inspected.canManageZones)}
              />
            </div>
          ) : (
            <div>
              <label htmlFor="deploy-prefix" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                {t('节点命名前缀', 'Node label prefix')}
              </label>
              <input
                id="deploy-prefix"
                className="cf-input"
                value={nodePrefix}
                onChange={(e) => setNodePrefix(e.target.value)}
                placeholder="CFcat"
              />
            </div>
          )}
        </div>

        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '20px', marginBottom: '16px' }} className="t-meta">
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
            <input type="checkbox" checked={echEnabled} onChange={(e) => setEchEnabled(e.target.checked)} />
            <span>{t('默认在订阅中开启 ECH (Encrypted Client Hello)', 'Enable ECH in generated subscriptions')}</span>
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', cursor: 'pointer' }}>
            <input type="checkbox" checked={strictWsPath} onChange={(e) => setStrictWsPath(e.target.checked)} />
            <span>{t('严格校验 WebSocket 路径', 'Enforce strict WebSocket path')}</span>
          </label>
        </div>

        <div style={{ marginBottom: '20px' }}>
          <button
            type="button"
            className="t-meta"
            onClick={() => setShowAdvanced(!showAdvanced)}
            style={{ border: 0, background: 'transparent', color: 'var(--accent)', cursor: 'pointer', padding: 0, fontWeight: 500, textAlign: 'left' }}
          >
            {showAdvanced
              ? t('收起进阶与安全参数', 'Hide advanced & owner-protection parameters')
              : t('展开进阶与安全参数 (UUID / 管理路径 / 订阅令牌 / WS 路径 / 伪装站点)', 'Advanced & owner-protection parameters (UUID, admin path, sub token, WS path, disguise URL)')}
          </button>

          {showAdvanced && (
            <div
              style={{
                marginTop: '14px',
                paddingTop: '14px',
                borderTop: '1px solid var(--border-hairline)',
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                gap: '14px',
              }}
            >
              <div>
                <label htmlFor="adv-uuid" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                  {t('自定义 UUID (留空自动生成)', 'Custom UUID (auto if blank)')}
                </label>
                <input
                  id="adv-uuid"
                  className="cf-input font-mono-num"
                  value={customUuid}
                  onChange={(e) => setCustomUuid(e.target.value)}
                  placeholder="UUIDv4"
                />
              </div>
              <div>
                <label htmlFor="adv-pwd" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                  {t('边缘管理后台密码 (留空随机)', 'Edge admin password')}
                </label>
                <input
                  id="adv-pwd"
                  className="cf-input font-mono-num"
                  value={adminPassword}
                  onChange={(e) => setAdminPassword(e.target.value)}
                  placeholder={t('14 位随机密钥', '14-char random')}
                />
              </div>
              <div>
                <label htmlFor="adv-admin-path" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                  {t('隐藏管理路径 (留空自动 /ctl-随机)', 'Secret admin path (auto /ctl-xxxx)')}
                </label>
                <input
                  id="adv-admin-path"
                  className="cf-input font-mono-num"
                  value={adminPath}
                  onChange={(e) => setAdminPath(e.target.value)}
                  placeholder="/ctl-a1b2c3d4"
                />
              </div>
              <div>
                <label htmlFor="adv-sub-token" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                  {t('独立可撤销订阅令牌 (留空随机)', 'Revocable sub token (auto if blank)')}
                </label>
                <input
                  id="adv-sub-token"
                  className="cf-input font-mono-num"
                  value={subToken}
                  onChange={(e) => setSubToken(e.target.value)}
                  placeholder={t('24 位随机令牌 (不暴露 UUID)', '24-char token (decoupled from UUID)')}
                />
              </div>
              <div>
                <label htmlFor="adv-path" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                  {t('WebSocket 路径 (留空自动 /ws-随机)', 'WebSocket path (auto /ws-xxxx)')}
                </label>
                <input
                  id="adv-path"
                  className="cf-input font-mono-num"
                  value={wsPath}
                  onChange={(e) => setWsPath(e.target.value)}
                  placeholder="/ws-a1b2c3d4"
                />
              </div>
              <div>
                <label htmlFor="adv-disguise" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
                  {t('根路径反代伪装 URL (可选)', 'Root camouflage URL (optional)')}
                </label>
                <input
                  id="adv-disguise"
                  className="cf-input font-mono-num"
                  value={disguiseUrl}
                  onChange={(e) => setDisguiseUrl(e.target.value)}
                  placeholder="https://example.com"
                />
              </div>
            </div>
          )}
        </div>

        {error && (
          <div className="cf-notice cf-notice-err" style={{ marginBottom: '16px' }}>
            {error}
          </div>
        )}
        {successMsg && (
          <div className="cf-notice cf-notice-ok" style={{ marginBottom: '16px' }}>
            {successMsg}
          </div>
        )}

        <button type="submit" className="cf-btn-primary" disabled={deploying || !canDeployNow}>
          {deploying && <Loader2 size={16} className="animate-spin" />}
          {deploying
            ? t('正在编译并部署至 Cloudflare...', 'Deploying to Cloudflare...')
            : authMode === 'wrangler'
              ? t(`通过 Wrangler 部署 ${projectName || 'cfcat'}`, `Deploy ${projectName || 'cfcat'} via Wrangler`)
              : t(
                  `部署至 Cloudflare ${apiTarget === 'worker' ? 'Workers' : 'Pages'}`,
                  `Deploy to Cloudflare ${apiTarget === 'worker' ? 'Workers' : 'Pages'}`
                )}
        </button>
      </form>
    </section>
  );
};
