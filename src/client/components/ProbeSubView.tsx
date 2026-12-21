import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, Loader2 } from 'lucide-react';
import type { ActiveDeployment, NodeProbeResult } from '../../shared/types.ts';
import { probeNodesApi, updateKvConfigApi } from '../lib/api.ts';
import { useLang } from '../lib/i18n.tsx';

interface ProbeSubViewProps {
  deployment: ActiveDeployment | null;
  token: string;
  onUpdateDeployment: (next: ActiveDeployment) => void;
}

export const ProbeSubView: React.FC<ProbeSubViewProps> = ({
  deployment,
  token,
  onUpdateDeployment,
}) => {
  const { t } = useLang();
  const [probing, setProbing] = useState(false);
  const [probeError, setProbeError] = useState('');
  const [probeMap, setProbeMap] = useState<Record<string, NodeProbeResult>>({});
  const [probeSummary, setProbeSummary] = useState('');

  const [savingFastest, setSavingFastest] = useState(false);
  const [kvMsg, setKvMsg] = useState('');

  const [showCustomEps, setShowCustomEps] = useState(false);
  const [customEpsText, setCustomEpsText] = useState('');

  const [exportFmt, setExportFmt] = useState<'clash' | 'singbox' | 'base64'>('clash');
  const [copiedFmt, setCopiedFmt] = useState(false);
  const [copiedUri, setCopiedUri] = useState('');

  const nodes = deployment?.subscription.nodes || [];

  const sortedNodes = useMemo(() => {
    if (Object.keys(probeMap).length === 0) return nodes;
    return [...nodes].sort((a, b) => {
      const ra = probeMap[`${a.server}:${a.port}`];
      const rb = probeMap[`${b.server}:${b.port}`];
      const la = ra?.ok && ra.latencyMs !== null ? ra.latencyMs : Number.MAX_SAFE_INTEGER;
      const lb = rb?.ok && rb.latencyMs !== null ? rb.latencyMs : Number.MAX_SAFE_INTEGER;
      return la - lb;
    });
  }, [nodes, probeMap]);

  async function handleRunProbe() {
    if (!deployment) return;
    setProbeError('');
    setKvMsg('');
    setProbing(true);
    try {
      const res = await probeNodesApi({
        host: deployment.activeHost,
        uuid: deployment.uuid,
        wsPath: deployment.wsPath,
        nodes: nodes.map((n) => ({
          id: n.id,
          label: n.label,
          server: n.server,
          port: n.port,
          tls: n.tls,
        })),
      });
      const map: Record<string, NodeProbeResult> = {};
      for (const r of res.results) {
        map[`${r.server}:${r.port}`] = r;
      }
      setProbeMap(map);
      setProbeSummary(
        res.echFallbackCount > 0
          ? t(
              `实测 ${res.tested} 个入口：本地明文 SNI 受限，已自动回退检测 ECH 外层通道，${res.echFallbackCount} 条可用。`,
              `Probed ${res.tested} endpoints: local plain SNI restricted; ${res.echFallbackCount} reachable via ECH fallback.`
            )
          : t(
              `端到端 VLESS+WS+TLS 穿透实测完成：${res.reachable} / ${res.tested} 个入口成功返回 gstatic 204。`,
              `End-to-end VLESS+WS+TLS penetration test: ${res.reachable} / ${res.tested} returned gstatic 204.`
            )
      );
    } catch (err) {
      setProbeError(err instanceof Error ? err.message : t('测速失败', 'Probe failed'));
    } finally {
      setProbing(false);
    }
  }

  async function handleSaveEndpointsToKv(endpointsToWrite?: Array<{ host: string; port: number; label: string; region?: string }>, rawText?: string) {
    if (!deployment || !deployment.kvNamespaceId) return;
    setSavingFastest(true);
    setKvMsg('');
    setProbeError('');
    try {
      const useWrangler = deployment.mode === 'wrangler';
      const res = await updateKvConfigApi({
        useWrangler,
        token: useWrangler ? undefined : token,
        accountId: deployment.accountId,
        projectName: deployment.projectName,
        kvNamespaceId: deployment.kvNamespaceId,
        host: deployment.activeHost,
        endpoints: endpointsToWrite,
        endpointsText: rawText,
      });
      onUpdateDeployment({
        ...deployment,
        subscription: res.subscription,
      });
      setKvMsg(t('已将优选入口列表热写入 Workers KV 并刷新订阅。', 'Saved optimal endpoints to Workers KV and refreshed subscriptions.'));
      setShowCustomEps(false);
    } catch (err) {
      setProbeError(err instanceof Error ? err.message : t('写入 KV 失败', 'KV save failed'));
    } finally {
      setSavingFastest(false);
    }
  }

  const fastestEndpoints = useMemo(() => {
    return sortedNodes
      .filter((n) => n.server !== deployment?.activeHost && probeMap[`${n.server}:${n.port}`]?.ok)
      .slice(0, 16)
      .map((n) => ({ host: n.server, port: n.port, label: n.label, region: n.region }));
  }, [sortedNodes, probeMap, deployment?.activeHost]);

  const exportContent = !deployment
    ? ''
    : exportFmt === 'clash'
      ? deployment.subscription.clashYaml
      : exportFmt === 'singbox'
        ? deployment.subscription.singboxJson
        : deployment.subscription.base64Content;

  async function handleCopyExport() {
    if (!exportContent) return;
    await navigator.clipboard.writeText(exportContent);
    setCopiedFmt(true);
    setTimeout(() => setCopiedFmt(false), 1500);
  }

  function handleDownloadExport() {
    if (!exportContent) return;
    const ext = exportFmt === 'clash' ? 'yaml' : exportFmt === 'singbox' ? 'json' : 'txt';
    const blob = new Blob([exportContent], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cfcat-${exportFmt}.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  if (!deployment) {
    return (
      <section
        style={{
          background: 'var(--bg-surface)',
          border: '1px solid var(--border-hairline)',
          padding: '28px',
        }}
      >
        <h2 className="t-heading">{t('端到端穿透测速与订阅导出', 'E2E VLESS penetration probe & export')}</h2>
        <p className="t-body" style={{ color: 'var(--ink-secondary)', marginTop: '8px' }}>
          {t(
            '请先在「部署与托管」上线节点，或在右侧台账载入已有域名和 UUID，即可执行真实 VLESS+WS+TLS 穿透测速并导出 Clash / sing-box 配置。',
            'Deploy a node or load an existing host and UUID in the right ledger to run real end-to-end VLESS+WS+TLS probes and export client configs.'
          )}
        </p>
      </section>
    );
  }

  return (
    <section
      style={{
        background: 'var(--bg-surface)',
        border: '1px solid var(--border-hairline)',
        padding: '28px',
      }}
    >
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
        <h2 className="t-heading">
          {t(`端到端 VLESS+WS+TLS 穿透测速 (${nodes.length} 条入口)`, `E2E VLESS+WS+TLS probe (${nodes.length} endpoints)`)}
        </h2>
        <button type="button" className="cf-btn-primary" onClick={handleRunProbe} disabled={probing}>
          {probing && <Loader2 size={15} className="animate-spin" />}
          {probing ? t('穿透测速中...', 'Probing E2E...') : t('运行真实穿透测速', 'Run E2E probe')}
        </button>
      </div>

      <p className="t-body" style={{ color: 'var(--ink-secondary)', marginTop: '8px', marginBottom: '16px', maxWidth: '64ch' }}>
        {t(
          '不同于仅测 TCP 握手的假测速，此处直接发起真实 WebSocket 升级、校验 UUID 并经由你的边缘节点穿透请求 gstatic/generate_204 计算往返 RTT。',
          'Performs a full WebSocket upgrade, authenticates your UUID, and proxies an HTTP request to gstatic/generate_204 to measure genuine end-to-end RTT.'
        )}
      </p>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', marginBottom: '16px' }}>
        {deployment.kvNamespaceId && fastestEndpoints.length > 0 && (
          <button
            type="button"
            className="cf-btn-secondary"
            disabled={savingFastest}
            onClick={() => handleSaveEndpointsToKv(fastestEndpoints)}
          >
            {savingFastest ? t('写入中...', 'Saving...') : t(`将最快的 ${fastestEndpoints.length} 个入口热写回 KV`, `Save fastest ${fastestEndpoints.length} to KV`)}
          </button>
        )}
        {deployment.kvNamespaceId && (
          <button type="button" className="cf-btn-secondary" onClick={() => setShowCustomEps(!showCustomEps)}>
            {showCustomEps ? t('收起自定义入口', 'Hide custom list') : t('自定义优选入口写回 KV', 'Paste custom endpoints')}
          </button>
        )}
        <button
          type="button"
          className="cf-btn-secondary"
          onClick={async () => {
            await navigator.clipboard.writeText(sortedNodes.map((n) => n.uri).join('\n'));
            setCopiedUri('ALL');
            setTimeout(() => setCopiedUri(''), 1400);
          }}
        >
          {copiedUri === 'ALL' ? t('已复制全部链接', 'Copied all URIs') : t('复制全部 VLESS 链接', 'Copy all VLESS URIs')}
        </button>
      </div>

      {showCustomEps && (
        <div style={{ borderTop: '1px solid var(--border-hairline)', borderBottom: '1px solid var(--border-hairline)', padding: '14px 0', marginBottom: '16px' }}>
          <label htmlFor="custom-eps" className="t-meta" style={{ display: 'block', fontWeight: 500, marginBottom: '6px' }}>
            {t('每行一个入口 (IP或域名:端口#备注)', 'One endpoint per line (host:port#label)')}
          </label>
          <textarea
            id="custom-eps"
            className="cf-textarea"
            rows={4}
            value={customEpsText}
            onChange={(e) => setCustomEpsText(e.target.value)}
            placeholder={'104.17.147.22:443#CF-Fast-01\nvisa.cn:443#Visa-CN'}
            style={{ marginBottom: '10px' }}
          />
          <button
            type="button"
            className="cf-btn-secondary"
            disabled={savingFastest || !customEpsText.trim()}
            onClick={() => handleSaveEndpointsToKv(undefined, customEpsText)}
          >
            {t('热写入 KV 并刷新订阅', 'Write to KV')}
          </button>
        </div>
      )}

      {probeError && <div className="cf-notice cf-notice-err" style={{ marginBottom: '14px' }}>{probeError}</div>}
      {probeSummary && <div className="cf-notice cf-notice-ok" style={{ marginBottom: '14px' }}>{probeSummary}</div>}
      {kvMsg && <div className="cf-notice cf-notice-ok" style={{ marginBottom: '14px' }}>{kvMsg}</div>}

      <div style={{ overflowX: 'auto', border: '1px solid var(--border-hairline)', marginBottom: '26px', maxHeight: '360px', overflowY: 'auto' }}>
        <table className="cf-table">
          <thead>
            <tr>
              <th>{t('节点标签', 'Label')}</th>
              <th>{t('入口地址', 'Endpoint')}</th>
              <th>{t('穿透诊断', 'E2E Status')}</th>
              <th>RTT</th>
              <th>URI</th>
            </tr>
          </thead>
          <tbody>
            {sortedNodes.map((node) => {
              const p = probeMap[`${node.server}:${node.port}`];
              const key = `${node.server}:${node.port}`;
              return (
                <tr key={key}>
                  <td style={{ fontWeight: 500, whiteSpace: 'nowrap' }}>{node.label}</td>
                  <td className="font-mono-num" style={{ color: 'var(--ink-secondary)', whiteSpace: 'nowrap' }}>
                    {node.server}:{node.port}
                  </td>
                  <td
                    style={{
                      color: !p
                        ? 'var(--ink-secondary)'
                        : p.ok
                          ? p.mode === 'ech'
                            ? 'var(--accent)'
                            : 'var(--status-ok)'
                          : 'var(--status-err)',
                      fontWeight: p ? 500 : 400,
                    }}
                  >
                    {!p ? t('未测试', 'Pending') : p.detail}
                  </td>
                  <td className="font-mono-num" style={{ whiteSpace: 'nowrap', fontWeight: 600 }}>
                    {p?.latencyMs != null ? `${p.latencyMs}ms` : '-'}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="cf-btn-secondary"
                      style={{ padding: '4px 8px' }}
                      onClick={async () => {
                        await navigator.clipboard.writeText(node.uri);
                        setCopiedUri(key);
                        setTimeout(() => setCopiedUri(''), 1400);
                      }}
                    >
                      {copiedUri === key ? <Check size={13} /> : <Copy size={13} />}
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Config Exporter */}
      <div style={{ borderTop: '1px solid var(--border-hairline)', paddingTop: '22px' }}>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: '12px', marginBottom: '12px' }}>
          <div className="cf-segmented" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={exportFmt === 'clash'}
              className="cf-segmented-item"
              onClick={() => setExportFmt('clash')}
            >
              Clash Meta YAML
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={exportFmt === 'singbox'}
              className="cf-segmented-item"
              onClick={() => setExportFmt('singbox')}
            >
              sing-box JSON
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={exportFmt === 'base64'}
              className="cf-segmented-item"
              onClick={() => setExportFmt('base64')}
            >
              Base64
            </button>
          </div>

          <div style={{ display: 'flex', gap: '8px' }}>
            <button type="button" className="cf-btn-secondary" onClick={handleCopyExport}>
              {copiedFmt ? <Check size={14} /> : <Copy size={14} />}
              {copiedFmt ? t('已复制', 'Copied') : t('复制配置', 'Copy')}
            </button>
            <button type="button" className="cf-btn-secondary" onClick={handleDownloadExport}>
              <Download size={14} />
              {t('下载文件', 'Download')}
            </button>
          </div>
        </div>

        <pre
          className="font-mono-num t-meta"
          style={{
            margin: 0,
            padding: '14px',
            background: 'var(--bg-recessed)',
            border: '1px solid var(--border-hairline)',
            maxHeight: '280px',
            overflow: 'auto',
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-all',
          }}
        >
          {exportContent}
        </pre>
      </div>
    </section>
  );
};
