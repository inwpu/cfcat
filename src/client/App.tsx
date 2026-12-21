import React, { useEffect, useState } from 'react';
import type { ActiveDeployment } from '../shared/types.ts';
import { ActiveLedger } from './components/ActiveLedger.tsx';
import { BrandMark } from './components/BrandMark.tsx';
import { DeployView } from './components/DeployView.tsx';
import { HunterView } from './components/HunterView.tsx';
import { ProbeSubView } from './components/ProbeSubView.tsx';
import { RoutingView } from './components/RoutingView.tsx';
import { updateKvConfigApi } from './lib/api.ts';
import { LangProvider, useLang } from './lib/i18n.tsx';

type TabKey = 'deploy' | 'routing' | 'hunter' | 'probe';

const STORAGE_KEY = 'cfcat_active_deployment_v1';

function loadSavedDeployment(): ActiveDeployment | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as ActiveDeployment;
    if (parsed?.activeHost && parsed?.uuid && parsed?.subscription) return parsed;
  } catch {
    // ignore corrupted cache
  }
  return null;
}

const WorkbenchShell: React.FC = () => {
  const { lang, setLang, t } = useLang();
  const [tab, setTab] = useState<TabKey>('deploy');
  const [token, setToken] = useState('');
  const [prefilledProxyIp, setPrefilledProxyIp] = useState('');
  const [deployment, setDeployment] = useState<ActiveDeployment | null>(() => loadSavedDeployment());
  const [bannerNote, setBannerNote] = useState('');

  useEffect(() => {
    try {
      if (deployment) localStorage.setItem(STORAGE_KEY, JSON.stringify(deployment));
      else localStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore storage quota errors
    }
  }, [deployment]);

  async function handleApplyProxyIpFromHunter(raw: string, writeKvImmediately: boolean) {
    setPrefilledProxyIp(raw);
    if (writeKvImmediately && deployment?.kvNamespaceId) {
      const useWrangler = deployment.mode === 'wrangler';
      if (!useWrangler && !token.trim()) {
        setBannerNote(t(`已选定 ${raw}，请前往「热更新与路由」确认保存。`, `Selected ${raw}. Confirm in Live KV tab.`));
        setTab('routing');
        return;
      }
      const res = await updateKvConfigApi({
        useWrangler,
        token: useWrangler ? undefined : token,
        accountId: deployment.accountId,
        projectName: deployment.projectName,
        kvNamespaceId: deployment.kvNamespaceId,
        host: deployment.activeHost,
        proxyIp: raw,
      });
      setDeployment({
        ...deployment,
        proxyIp: raw,
        subscription: res.subscription,
      });
      setBannerNote(t(`已将 ${raw} 热写入 Workers KV，无需重部署。`, `Hot-updated ProxyIP to ${raw} in Workers KV.`));
    } else {
      setBannerNote(t(`已将 ${raw} 填入部署配置。`, `Filled ${raw} into deployment form.`));
      setTab('deploy');
    }
  }

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>
      {/* Compact architectural masthead: single line on desktop, crisp two-tier bar on mobile */}
      <header
        style={{
          position: 'sticky',
          top: 0,
          zIndex: 30,
          background: 'var(--bg-surface)',
          borderBottom: '1px solid var(--border-hairline)',
        }}
      >
        <div
          style={{
            maxWidth: '1220px',
            margin: '0 auto',
            padding: '0 20px',
            height: '56px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '20px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexShrink: 0 }}>
            <BrandMark size={24} />
            <span
              style={{
                fontSize: '1.375rem',
                fontWeight: 700,
                letterSpacing: '-0.03em',
                color: 'var(--ink-primary)',
                lineHeight: 1,
              }}
            >
              cfcat
            </span>
          </div>

          <nav
            role="tablist"
            aria-label={t('工作台模块', 'Workbench instruments')}
            className="hidden md:flex"
            style={{
              alignItems: 'center',
              gap: '24px',
            }}
          >
            <button type="button" role="tab" aria-selected={tab === 'deploy'} className="cf-nav-tab" onClick={() => setTab('deploy')}>
              {t('部署与托管', 'Deploy')}
            </button>
            <button type="button" role="tab" aria-selected={tab === 'routing'} className="cf-nav-tab" onClick={() => setTab('routing')}>
              {t('热更新与路由', 'Live KV')}
            </button>
            <button type="button" role="tab" aria-selected={tab === 'hunter'} className="cf-nav-tab" onClick={() => setTab('hunter')}>
              {t('家宽淘池', 'ProxyIP Hunter')}
            </button>
            <button type="button" role="tab" aria-selected={tab === 'probe'} className="cf-nav-tab" onClick={() => setTab('probe')}>
              {t('测速与订阅', 'Probe & Sub')}
            </button>
          </nav>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexShrink: 0 }}>
            <div className="cf-segmented" role="radiogroup" aria-label="Language">
              <button
                type="button"
                role="radio"
                aria-checked={lang === 'zh'}
                aria-pressed={lang === 'zh'}
                className="cf-segmented-item"
                style={{ padding: '4px 8px' }}
                onClick={() => setLang('zh')}
              >
                中文
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={lang === 'en'}
                aria-pressed={lang === 'en'}
                className="cf-segmented-item"
                style={{ padding: '4px 8px' }}
                onClick={() => setLang('en')}
              >
                EN
              </button>
            </div>
          </div>
        </div>

        <nav
          role="tablist"
          aria-label={t('移动端工作台模块', 'Mobile workbench tabs')}
          className="flex md:hidden"
          style={{
            borderTop: '1px solid var(--border-hairline)',
            padding: '0 8px',
          }}
        >
          <button type="button" role="tab" aria-selected={tab === 'deploy'} className="cf-mobile-nav-tab" onClick={() => setTab('deploy')}>
            {t('部署托管', 'Deploy')}
          </button>
          <button type="button" role="tab" aria-selected={tab === 'routing'} className="cf-mobile-nav-tab" onClick={() => setTab('routing')}>
            {t('KV热更新', 'Live KV')}
          </button>
          <button type="button" role="tab" aria-selected={tab === 'hunter'} className="cf-mobile-nav-tab" onClick={() => setTab('hunter')}>
            {t('家宽淘池', 'Hunter')}
          </button>
          <button type="button" role="tab" aria-selected={tab === 'probe'} className="cf-mobile-nav-tab" onClick={() => setTab('probe')}>
            {t('测速订阅', 'Probe')}
          </button>
        </nav>
      </header>

      {/* Direct live workbench opening (zero marketing hero banner) */}
      <main
        style={{
          flex: 1,
          width: '100%',
          maxWidth: '1220px',
          margin: '0 auto',
          padding: '24px 20px 44px',
        }}
      >
        {bannerNote && (
          <div
            className="cf-notice cf-notice-ok"
            style={{
              marginBottom: '18px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: '12px',
            }}
          >
            <span>{bannerNote}</span>
            <button
              type="button"
              onClick={() => setBannerNote('')}
              style={{ border: 0, background: 'transparent', color: 'inherit', cursor: 'pointer', fontWeight: 600 }}
            >
              ×
            </button>
          </div>
        )}

        <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1fr)_360px] lg:items-start">
          <div>
            {tab === 'deploy' && (
              <DeployView
                token={token}
                onTokenChange={setToken}
                prefilledProxyIp={prefilledProxyIp}
                onDeployed={(dep) => {
                  setDeployment(dep);
                  setBannerNote('');
                }}
                onOpenHunter={() => setTab('hunter')}
              />
            )}

            {tab === 'routing' && (
              <RoutingView
                deployment={deployment}
                token={token}
                onUpdateDeployment={setDeployment}
                onOpenHunter={() => setTab('hunter')}
              />
            )}

            {tab === 'hunter' && (
              <HunterView
                hasActiveKv={Boolean(deployment?.kvNamespaceId)}
                onApplyProxyIp={handleApplyProxyIpFromHunter}
              />
            )}

            {tab === 'probe' && (
              <ProbeSubView
                deployment={deployment}
                token={token}
                onUpdateDeployment={setDeployment}
              />
            )}
          </div>

          <div className="lg:sticky lg:top-[76px]">
            <ActiveLedger
              deployment={deployment}
              onQuickLoad={(dep) => {
                setDeployment(dep);
                setTab('probe');
              }}
              onClear={() => {
                setDeployment(null);
                setBannerNote('');
              }}
            />
          </div>
        </div>
      </main>

      <footer
        className="t-meta"
        style={{
          borderTop: '1px solid var(--border-hairline)',
          background: 'var(--bg-surface)',
          color: 'var(--ink-secondary)',
          padding: '14px 20px',
        }}
      >
        <div
          style={{
            maxWidth: '1220px',
            margin: '0 auto',
            display: 'flex',
            flexWrap: 'wrap',
            justifyContent: 'space-between',
            gap: '8px',
          }}
        >
          <span>{t('cfcat 私有本地工作台 (127.0.0.1) · 零持久化令牌 · 仅个人自建使用', 'cfcat private local workbench (127.0.0.1) · stateless tokens · personal owner-only')}</span>
          <span>{t('支持 Workers 与 Pages 双模式 · 默认启用随机路径与防滥用保护', 'Workers & Pages dual-mode · owner-only anti-abuse defaults enabled')}</span>
        </div>
      </footer>
    </div>
  );
};

export const App: React.FC = () => (
  <LangProvider>
    <WorkbenchShell />
  </LangProvider>
);

export default App;
