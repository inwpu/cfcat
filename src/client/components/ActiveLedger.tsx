import React, { useEffect, useState } from 'react';
import { Check, Copy, ExternalLink } from 'lucide-react';
import QRCode from 'qrcode';
import type { ActiveDeployment } from '../../shared/types.ts';
import { quickSubApi } from '../lib/api.ts';
import { useLang } from '../lib/i18n.tsx';

interface ActiveLedgerProps {
  deployment: ActiveDeployment | null;
  onQuickLoad: (dep: ActiveDeployment) => void;
  onClear: () => void;
}

export const ActiveLedger: React.FC<ActiveLedgerProps> = ({
  deployment,
  onQuickLoad,
  onClear,
}) => {
  const { t } = useLang();
  const [qrSvg, setQrSvg] = useState<string>('');
  const [copiedKey, setCopiedKey] = useState<string>('');

  const [quickHost, setQuickHost] = useState('');
  const [quickUuid, setQuickUuid] = useState('');
  const [quickPath, setQuickPath] = useState('/');
  const [quickBusy, setQuickBusy] = useState(false);
  const [quickErr, setQuickErr] = useState('');

  const subUrl = deployment?.subscription.universalUrl || '';

  useEffect(() => {
    let active = true;
    if (!subUrl) {
      setQrSvg('');
      return;
    }
    QRCode.toString(subUrl, {
      type: 'svg',
      margin: 0,
      color: { dark: '#0F172A', light: '#FFFFFF' },
    })
      .then((svg) => {
        if (active) setQrSvg(svg);
      })
      .catch(() => {
        if (active) setQrSvg('');
      });
    return () => {
      active = false;
    };
  }, [subUrl]);

  async function copyText(key: string, text: string) {
    if (!text) return;
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1500);
  }

  async function handleQuickLoad(e: React.FormEvent) {
    e.preventDefault();
    setQuickErr('');
    setQuickBusy(true);
    try {
      const { subscription } = await quickSubApi({
        host: quickHost,
        uuid: quickUuid,
        wsPath: quickPath,
      });
      onQuickLoad({
        mode: 'quick',
        accountId: '',
        accountName: t('离线加载', 'Offline loaded'),
        projectName: subscription.host.split('.')[0] || 'cfcat',
        kvNamespaceId: '',
        defaultHost: subscription.host,
        activeHost: subscription.host,
        uuid: subscription.uuid,
        adminPassword: '',
        adminPath: subscription.adminPath || '/admin',
        subToken: subscription.subToken,
        subEnabled: true,
        tunnelEnabled: true,
        wsPath: subscription.wsPath,
        strictWsPath: subscription.wsPath.split('?')[0] !== '/',
        proxyIp: '',
        outboundProxy: '',
        disguiseUrl: '',
        nodePrefix: 'CFcat',
        ech: subscription.ech,
        domainBinding: null,
        subscription,
      });
    } catch (err) {
      setQuickErr(err instanceof Error ? err.message : t('生成失败', 'Failed to generate'));
    } finally {
      setQuickBusy(false);
    }
  }

  if (!deployment) {
    return (
      <aside
        style={{
          background: 'var(--bg-surface)',
          border: '1px solid var(--border-hairline)',
          padding: '24px',
        }}
      >
        <h2 className="t-heading">{t('当前实例台账', 'Active instance')}</h2>
        <p className="t-meta" style={{ color: 'var(--ink-secondary)', marginTop: '8px', marginBottom: '20px' }}>
          {t(
            '部署或恢复节点后，订阅地址、离线二维码与凭据会固定显示在这里。也可直接载入已有节点域名和 UUID。',
            'Deploy or recover a node to pin its subscription, QR code, and credentials here, or load an existing host below.'
          )}
        </p>

        <form onSubmit={handleQuickLoad} style={{ borderTop: '1px solid var(--border-hairline)', paddingTop: '18px' }}>
          <div style={{ marginBottom: '12px' }}>
            <label htmlFor="ledger-host" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
              {t('已有节点域名', 'Existing node host')}
            </label>
            <input
              id="ledger-host"
              className="cf-input font-mono-num"
              value={quickHost}
              onChange={(e) => setQuickHost(e.target.value)}
              placeholder="cfcat.example.workers.dev"
              required
            />
          </div>
          <div style={{ marginBottom: '12px' }}>
            <label htmlFor="ledger-uuid" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
              UUID
            </label>
            <input
              id="ledger-uuid"
              className="cf-input font-mono-num"
              value={quickUuid}
              onChange={(e) => setQuickUuid(e.target.value)}
              placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
              required
            />
          </div>
          <div style={{ marginBottom: '16px' }}>
            <label htmlFor="ledger-path" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
              {t('WebSocket 路径', 'WebSocket path')}
            </label>
            <input
              id="ledger-path"
              className="cf-input font-mono-num"
              value={quickPath}
              onChange={(e) => setQuickPath(e.target.value)}
              placeholder="/"
            />
          </div>
          {quickErr && (
            <div className="cf-notice cf-notice-err" style={{ marginBottom: '12px' }}>
              {quickErr}
            </div>
          )}
          <button type="submit" className="cf-btn-primary" style={{ width: '100%' }} disabled={quickBusy}>
            {quickBusy ? t('正在生成...', 'Loading...') : t('载入节点并生成订阅', 'Load node & build profile')}
          </button>
        </form>

        <div
          className="t-meta"
          style={{
            marginTop: '18px',
            paddingTop: '14px',
            borderTop: '1px solid var(--border-hairline)',
            color: 'var(--ink-secondary)',
          }}
        >
          {t(
            '本地私有工作台仅监听 127.0.0.1 回环地址，并校验 Host 与跨站请求头，绝不对外公开暴露。',
            'Private local workbench locked to 127.0.0.1 loopback with Host and cross-site guards. Never publicly exposed.'
          )}
        </div>
      </aside>
    );
  }

  const outboundLabel = deployment.outboundProxy
    ? t('全流量链式代理', 'Chained SOCKS5/HTTP')
    : deployment.proxyIp
      ? `ProxyIP (${deployment.proxyIp.split(',')[0].trim()})`
      : t('边缘直连', 'Edge direct');

  const modeLabel =
    deployment.mode === 'wrangler'
      ? 'Wrangler Worker'
      : deployment.mode === 'api-worker'
        ? 'API Worker'
        : deployment.mode === 'api-pages'
          ? 'API Pages'
          : t('离线恢复', 'Offline');

  const adminPathLabel = (() => {
    if (deployment.adminPath) return deployment.adminPath;
    if (deployment.subscription.adminPath) return deployment.subscription.adminPath;
    try {
      return new URL(deployment.subscription.adminUrl).pathname || '/admin';
    } catch {
      return '/admin';
    }
  })();

  const tunnelActive = deployment.tunnelEnabled !== false;
  const subOpen = deployment.subEnabled !== false;

  return (
    <aside
      style={{
        background: 'var(--bg-surface)',
        border: '1px solid var(--border-hairline)',
        padding: '24px',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
        <h2 className="t-heading">{t('当前实例台账', 'Active instance')}</h2>
        <button type="button" className="cf-btn-secondary" onClick={onClear} style={{ padding: '5px 10px' }}>
          {t('清空会话', 'Clear')}
        </button>
      </div>

      <dl
        className="t-meta"
        style={{
          margin: '16px 0 0',
          paddingTop: '14px',
          borderTop: '1px solid var(--border-hairline)',
          display: 'grid',
          gridTemplateColumns: '88px 1fr',
          gap: '8px 10px',
        }}
      >
        <dt style={{ color: 'var(--ink-secondary)' }}>{t('活动域名', 'Host')}</dt>
        <dd className="font-mono-num" style={{ margin: 0, wordBreak: 'break-all', fontWeight: 600 }}>
          {deployment.activeHost}
        </dd>

        <dt style={{ color: 'var(--ink-secondary)' }}>{t('部署方式', 'Runtime')}</dt>
        <dd style={{ margin: 0 }}>{modeLabel}</dd>

        <dt style={{ color: 'var(--ink-secondary)' }}>{t('出站模式', 'Outbound')}</dt>
        <dd className="font-mono-num" style={{ margin: 0, wordBreak: 'break-all' }}>
          {outboundLabel}
        </dd>

        <dt style={{ color: 'var(--ink-secondary)' }}>{t('隧道状态', 'Tunnel')}</dt>
        <dd style={{ margin: 0, fontWeight: 500, color: tunnelActive ? 'var(--status-ok)' : 'var(--status-err)' }}>
          {tunnelActive ? t('运行中', 'Active') : t('已暂停 (总开关关闭)', 'Paused (kill-switch)')}
        </dd>

        <dt style={{ color: 'var(--ink-secondary)' }}>{t('订阅接口', 'Sub /sub')}</dt>
        <dd style={{ margin: 0, fontWeight: 500, color: subOpen ? 'var(--status-ok)' : 'var(--status-warn)' }}>
          {subOpen ? t('开放拉取', 'Open') : t('已锁定关闭', 'Locked')}
        </dd>

        <dt style={{ color: 'var(--ink-secondary)' }}>ECH</dt>
        <dd style={{ margin: 0, color: deployment.ech.enabled ? 'var(--status-ok)' : 'var(--ink-secondary)' }}>
          {deployment.ech.enabled ? t('已启用', 'Enabled') : t('关闭', 'Disabled')}
        </dd>

        {deployment.kvNamespaceId && (
          <>
            <dt style={{ color: 'var(--ink-secondary)' }}>KV ID</dt>
            <dd className="font-mono-num" style={{ margin: 0 }}>
              {deployment.kvNamespaceId.slice(0, 14)}...
            </dd>
          </>
        )}
      </dl>

      {!subOpen && (
        <div className="cf-notice cf-notice-warn" style={{ marginTop: '14px' }}>
          {t(
            '当前 /sub 订阅锁已关闭，外部拉取将返回伪装页。需要新增设备时请在「热更新与路由」临时开启。',
            'Subscription endpoint /sub is currently locked. Re-enable it in Live KV whenever you need to import on another device.'
          )}
        </div>
      )}

      {/* Instant Inline Offline SVG QR */}
      <div
        style={{
          marginTop: '18px',
          paddingTop: '18px',
          borderTop: '1px solid var(--border-hairline)',
          display: 'flex',
          gap: '16px',
          alignItems: 'center',
        }}
      >
        {qrSvg && (
          <div
            className="cf-qr-box"
            dangerouslySetInnerHTML={{ __html: qrSvg }}
          />
        )}
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="t-meta" style={{ fontWeight: 600, marginBottom: '6px' }}>
            {t('通用订阅链接', 'Universal subscription')}
          </div>
          <div
            className="t-meta font-mono-num"
            style={{
              color: 'var(--ink-secondary)',
              wordBreak: 'break-all',
              marginBottom: '10px',
              display: '-webkit-box',
              WebkitLineClamp: 3,
              WebkitBoxOrient: 'vertical',
              overflow: 'hidden',
            }}
          >
            {subUrl}
          </div>
          <button
            type="button"
            className="cf-btn-primary"
            style={{ width: '100%', padding: '7px 12px', fontSize: 'var(--text-meta)' }}
            onClick={() => copyText('sub', subUrl)}
          >
            {copiedKey === 'sub' ? <Check size={14} /> : <Copy size={14} />}
            {copiedKey === 'sub' ? t('已复制订阅', 'Copied') : t('复制通用订阅', 'Copy universal URL')}
          </button>
        </div>
      </div>

      {/* Client quick deep links */}
      <div style={{ marginTop: '14px', display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '6px' }}>
        <a className="cf-btn-secondary" href={deployment.subscription.deepLinks.clash}>
          Clash
        </a>
        <a className="cf-btn-secondary" href={deployment.subscription.deepLinks.shadowrocket}>
          Shadowrocket
        </a>
        <a className="cf-btn-secondary" href={deployment.subscription.deepLinks.v2rayng}>
          v2rayNG
        </a>
      </div>

      {/* Edge Admin & Credentials */}
      <div
        style={{
          marginTop: '18px',
          paddingTop: '14px',
          borderTop: '1px solid var(--border-hairline)',
          display: 'flex',
          flexDirection: 'column',
          gap: '10px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
          <span className="t-meta" style={{ color: 'var(--ink-secondary)' }}>
            {t('边缘后台', 'Edge admin')}
          </span>
          <a
            href={deployment.subscription.adminUrl}
            target="_blank"
            rel="noreferrer"
            className="t-meta font-mono-num"
            style={{ color: 'var(--accent)', fontWeight: 500, display: 'inline-flex', alignItems: 'center', gap: '4px', textDecoration: 'none', wordBreak: 'break-all' }}
          >
            {adminPathLabel}
            <ExternalLink size={13} />
          </a>
        </div>

        {deployment.adminPassword && (
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
            <span className="t-meta font-mono-num" style={{ color: 'var(--ink-primary)' }}>
              {t('密码: ', 'Pass: ')}
              {deployment.adminPassword}
            </span>
            <button
              type="button"
              className="cf-btn-secondary"
              style={{ padding: '4px 10px' }}
              onClick={() => copyText('pwd', deployment.adminPassword)}
            >
              {copiedKey === 'pwd' ? t('已复制', 'Copied') : t('复制', 'Copy')}
            </button>
          </div>
        )}

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
          <span className="t-meta font-mono-num" style={{ color: 'var(--ink-secondary)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            UUID: {deployment.uuid}
          </span>
          <button
            type="button"
            className="cf-btn-secondary"
            style={{ padding: '4px 10px' }}
            onClick={() => copyText('uuid', deployment.uuid)}
          >
            {copiedKey === 'uuid' ? t('已复制', 'Copied') : t('复制', 'Copy')}
          </button>
        </div>

        <div
          className="t-meta"
          style={{
            marginTop: '6px',
            paddingTop: '10px',
            borderTop: '1px solid var(--border-hairline)',
            color: 'var(--ink-secondary)',
          }}
        >
          {t(
            '私有本地工作台 (127.0.0.1) · 凭据仅存于当前浏览器会话',
            'Private local workbench (127.0.0.1) · credentials stay on your machine'
          )}
        </div>
      </div>
    </aside>
  );
};
