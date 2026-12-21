import React, { useMemo, useState } from 'react';
import { Check, Copy, Loader2 } from 'lucide-react';
import type { ProxyIpResult } from '../../shared/types.ts';
import { type HuntResponseData, huntProxyIpsApi, screenProxyIpsApi } from '../lib/api.ts';
import { useLang } from '../lib/i18n.tsx';

interface HunterViewProps {
  hasActiveKv: boolean;
  onApplyProxyIp: (raw: string, writeKvImmediately: boolean) => Promise<void> | void;
}

const REGIONS = ['ALL', 'HK', 'TW', 'JP', 'SG', 'KR', 'US', 'EU'] as const;

export const HunterView: React.FC<HunterViewProps> = ({ hasActiveKv, onApplyProxyIp }) => {
  const { t } = useLang();
  const [region, setRegion] = useState<string>('ALL');
  const [customFeedUrl, setCustomFeedUrl] = useState('');
  const [manualText, setManualText] = useState('');
  const [showManual, setShowManual] = useState(false);

  const [onlyResidential, setOnlyResidential] = useState(false);
  const [onlyValid, setOnlyValid] = useState(true);

  const [busy, setBusy] = useState(false);
  const [applyingRaw, setApplyingRaw] = useState('');
  const [copiedRaw, setCopiedRaw] = useState('');
  const [error, setError] = useState('');
  const [data, setData] = useState<HuntResponseData | null>(null);

  async function handleAutoHunt() {
    setError('');
    setBusy(true);
    try {
      const res = await huntProxyIpsApi({ region, customFeedUrl });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('淘池失败', 'Hunt failed'));
    } finally {
      setBusy(false);
    }
  }

  async function handleManualScreen(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const res = await screenProxyIpsApi(manualText);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('筛查失败', 'Screen failed'));
    } finally {
      setBusy(false);
    }
  }

  async function handleApply(raw: string, toKv: boolean) {
    setApplyingRaw(raw);
    try {
      await onApplyProxyIp(raw, toKv);
    } finally {
      setApplyingRaw('');
    }
  }

  async function handleCopy(raw: string) {
    await navigator.clipboard.writeText(raw);
    setCopiedRaw(raw);
    setTimeout(() => setCopiedRaw(''), 1400);
  }

  const visibleRows = useMemo<ProxyIpResult[]>(() => {
    if (!data) return [];
    return data.results.filter((r) => {
      if (onlyResidential) {
        return r.cfProxyOk === true && (r.grade === 'RESIDENTIAL_STRONG' || r.grade === 'RESIDENTIAL_CANDIDATE');
      }
      if (onlyValid) {
        return r.cfProxyOk === true;
      }
      return true;
    });
  }, [data, onlyResidential, onlyValid]);

  function gradeColor(grade: ProxyIpResult['grade']): string {
    if (grade === 'RESIDENTIAL_STRONG' || grade === 'RESIDENTIAL_CANDIDATE') return 'var(--status-ok)';
    if (grade === 'MOBILE' || grade === 'UNKNOWN') return 'var(--status-warn)';
    if (grade === 'DATACENTER' || grade === 'PROXY_FLAGGED') return 'var(--ink-secondary)';
    return 'var(--status-err)';
  }

  return (
    <section
      style={{
        background: 'var(--bg-surface)',
        border: '1px solid var(--border-hairline)',
        padding: '28px',
      }}
    >
      <h2 className="t-heading">{t('自动淘取与验证真反代家宽 ProxyIP', 'Residential ProxyIP harvester & TLS verifier')}</h2>
      <p className="t-body" style={{ color: 'var(--ink-secondary)', marginTop: '8px', marginBottom: '20px', maxWidth: '64ch' }}>
        {t(
          '并发解析公开 DoH 池与 GitHub 列表，先批量剔除机房段，再执行真实 Cloudflare TLS SNI /cdn-cgi/trace 反代实测（自动排除直连 CF 假阳性）并双库核验家宽属性。',
          'Harvests live DoH pools and GitHub lists, filters datacenters in batches, verifies genuine TLS reverse proxying via /cdn-cgi/trace, and double-checks exit ISP and PTR records.'
        )}
      </p>

      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '12px', marginBottom: '16px' }}>
        <div className="cf-segmented" role="radiogroup" aria-label={t('地区筛选', 'Region filter')} style={{ overflowX: 'auto', maxWidth: '100%' }}>
          {REGIONS.map((reg) => (
            <button
              key={reg}
              type="button"
              role="radio"
              aria-checked={region === reg}
              aria-pressed={region === reg}
              className="cf-segmented-item"
              onClick={() => setRegion(reg)}
            >
              {reg === 'ALL' ? t('全球', 'All') : reg}
            </button>
          ))}
        </div>

        <button type="button" className="cf-btn-primary" onClick={handleAutoHunt} disabled={busy}>
          {busy && <Loader2 size={15} className="animate-spin" />}
          {busy ? t('正在淘池实测...', 'Hunting & probing...') : t('运行自动淘池', 'Run automatic hunt')}
        </button>
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '14px', marginBottom: '16px' }} className="t-meta">
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '18px' }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={onlyResidential} onChange={(e) => setOnlyResidential(e.target.checked)} />
            <span>{t('仅看家宽候选', 'Residential only')}</span>
          </label>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
            <input type="checkbox" checked={onlyValid} onChange={(e) => setOnlyValid(e.target.checked)} />
            <span>{t('仅看真 CF 反代可用', 'Verified CF proxies only')}</span>
          </label>
        </div>

        <button
          type="button"
          onClick={() => setShowManual(!showManual)}
          className="t-meta"
          style={{ border: 0, background: 'transparent', color: 'var(--accent)', cursor: 'pointer', padding: 0, fontWeight: 500 }}
        >
          {showManual ? t('收起手动筛查', 'Hide manual input') : t('手动粘贴候选或自定义源', 'Manual list or custom feed')}
        </button>
      </div>

      {showManual && (
        <div style={{ borderTop: '1px solid var(--border-hairline)', borderBottom: '1px solid var(--border-hairline)', padding: '16px 0', marginBottom: '18px' }}>
          <div style={{ marginBottom: '12px' }}>
            <label htmlFor="hunt-feed" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
              {t('追加自定义 HTTPS 源 URL (自动淘池时一并拉取)', 'Extra HTTPS feed URL (optional)')}
            </label>
            <input
              id="hunt-feed"
              className="cf-input font-mono-num"
              value={customFeedUrl}
              onChange={(e) => setCustomFeedUrl(e.target.value)}
              placeholder="https://raw.githubusercontent.com/.../proxyip.txt"
            />
          </div>
          <form onSubmit={handleManualScreen}>
            <label htmlFor="hunt-manual" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
              {t('或直接粘贴候选列表 (每行一个 ip:port)', 'Or paste candidates (ip:port per line)')}
            </label>
            <textarea
              id="hunt-manual"
              className="cf-textarea"
              rows={4}
              value={manualText}
              onChange={(e) => setManualText(e.target.value)}
              placeholder={'1.2.3.4:443\n5.6.7.8:443#HK'}
              style={{ marginBottom: '10px' }}
            />
            <button type="submit" className="cf-btn-secondary" disabled={busy || !manualText.trim()}>
              {t('检测粘贴列表', 'Verify pasted list')}
            </button>
          </form>
        </div>
      )}

      {error && (
        <div className="cf-notice cf-notice-err" style={{ marginBottom: '16px' }}>
          {error}
        </div>
      )}

      {data && (
        <>
          <div className="cf-notice cf-notice-ok" style={{ marginBottom: '12px' }}>
            {t(
              `完成 (${data.elapsedSec ?? 0}s)：拉取 ${data.harvestedTotal} 条，精测 ${data.total} 条，真 CF 反代 ${data.cfVerifiedCount} 条，实测家宽 ${data.residentialCount} 条。`,
              `Finished (${data.elapsedSec ?? 0}s): harvested ${data.harvestedTotal}, probed ${data.total}, verified CF proxies ${data.cfVerifiedCount}, residential ${data.residentialCount}.`
            )}
          </div>

          {data.localProxySniffWarning && (
            <div className="cf-notice cf-notice-warn" style={{ marginBottom: '14px' }}>
              {t(
                '检测到本机代理 / TUN 开启了 TLS SNI 嗅探（所有候选均返回本机出口 IP）。请暂时关闭系统代理或对探测流量放行直连后再实测。',
                data.localProxySniffWarning
              )}
            </div>
          )}

          <div style={{ overflowX: 'auto', border: '1px solid var(--border-hairline)' }}>
            <table className="cf-table">
              <thead>
                <tr>
                  <th>ProxyIP</th>
                  <th>{t('成色分级', 'Classification')}</th>
                  <th>PoP</th>
                  <th>{t('地区 / ISP', 'Region / ISP')}</th>
                  <th>RTT</th>
                  <th>{t('操作', 'Action')}</th>
                </tr>
              </thead>
              <tbody>
                {visibleRows.length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ color: 'var(--ink-secondary)', textAlign: 'center', padding: '20px' }}>
                      {t('当前筛选条件下无匹配项，可取消勾选「仅看家宽候选」查看全部真反代节点。', 'No matching rows under current filters.')}
                    </td>
                  </tr>
                ) : (
                  visibleRows.map((row) => (
                    <tr key={row.raw}>
                      <td className="font-mono-num" style={{ fontWeight: 500, whiteSpace: 'nowrap' }}>
                        {row.raw}
                      </td>
                      <td style={{ color: gradeColor(row.grade), fontWeight: 600, whiteSpace: 'nowrap' }}>
                        {row.gradeLabel}
                      </td>
                      <td className="font-mono-num" style={{ color: 'var(--ink-secondary)' }}>
                        {row.cfColo || '-'}
                      </td>
                      <td>
                        <div>
                          {row.countryCode || '-'}
                          {row.city ? ` / ${row.city}` : ''}
                        </div>
                        <div style={{ color: 'var(--ink-secondary)' }}>{row.isp || row.connError || '-'}</div>
                      </td>
                      <td className="font-mono-num" style={{ whiteSpace: 'nowrap' }}>
                        {row.latencyMs !== null ? `${row.latencyMs}ms` : '-'}
                      </td>
                      <td style={{ whiteSpace: 'nowrap' }}>
                        <div style={{ display: 'inline-flex', gap: '6px' }}>
                          <button
                            type="button"
                            className="cf-btn-secondary"
                            style={{ padding: '4px 8px' }}
                            onClick={() => handleCopy(row.raw)}
                          >
                            {copiedRaw === row.raw ? <Check size={13} /> : <Copy size={13} />}
                          </button>
                          <button
                            type="button"
                            className="cf-btn-secondary"
                            style={{ padding: '4px 10px', color: 'var(--accent)' }}
                            disabled={applyingRaw === row.raw}
                            onClick={() => handleApply(row.raw, hasActiveKv)}
                          >
                            {applyingRaw === row.raw
                              ? t('写入中...', 'Saving...')
                              : hasActiveKv
                                ? t('热写入 KV', 'Apply to KV')
                                : t('填入部署', 'Use in deploy')}
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
};
