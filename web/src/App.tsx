import React, { useEffect, useMemo, useState } from 'react';
import { OfflineAdapter } from './adapters/OfflineAdapter';
import { RunnerApiAdapter } from './adapters/RunnerApiAdapter';
import { AppHeader, type AppMode, type NavItem, type ThemeMode } from './components/AppHeader';
import { CompatibilityAndLimits } from './components/CompatibilityAndLimits';
import { DownloadHub } from './components/DownloadHub';
import { OfflinePlanner } from './features/offline/OfflinePlanner';
import { RunnerApp } from './features/runner/RunnerApp';
import { WasmCoreClient } from './workers/coreClient';

function detectInitialTheme(): ThemeMode {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

export const App: React.FC<{ forcedMode?: AppMode }> = ({ forcedMode }) => {
  const mode: AppMode =
    forcedMode ?? (import.meta.env.VITE_APP_MODE === 'runner' ? 'runner' : 'offline');

  const [theme, setTheme] = useState<ThemeMode>(detectInitialTheme);
  const [activeView, setActiveView] = useState<string>(mode === 'offline' ? 'planner' : 'wizard');
  const [coreVersion, setCoreVersion] = useState<string | null>(null);
  const [wasmReady, setWasmReady] = useState(false);
  const [wasmError, setWasmError] = useState<string | null>(null);

  const offlineAdapter = useMemo(() => {
    if (mode !== 'offline') return null;
    return new OfflineAdapter(new WasmCoreClient());
  }, [mode]);

  const runnerApi = useMemo(() => {
    if (mode !== 'runner') return null;
    return new RunnerApiAdapter();
  }, [mode]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
  }, [theme]);

  useEffect(() => {
    if (!offlineAdapter) return;
    let active = true;
    offlineAdapter
      .coreVersion()
      .then((ver) => {
        if (!active) return;
        setCoreVersion(ver);
        setWasmReady(true);
      })
      .catch((err) => {
        if (!active) return;
        setWasmError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
      offlineAdapter.dispose();
    };
  }, [offlineAdapter]);

  const navItems: NavItem[] =
    mode === 'offline'
      ? [
          { id: 'planner', label: 'Offline-Planer' },
          { id: 'compatibility', label: 'Kompatibilität & Grenzen' },
          { id: 'download', label: 'Download-Hub' },
        ]
      : [
          { id: 'wizard', label: 'Migrations-Wizard' },
          { id: 'dashboard', label: 'Live-Dashboard' },
          { id: 'compatibility', label: 'Kompatibilität & Grenzen' },
          { id: 'download', label: 'Download-Hub' },
        ];

  return (
    <div className="app-shell">
      <AppHeader
        mode={mode}
        activeView={activeView}
        navItems={navItems}
        onSelectView={setActiveView}
        theme={theme}
        onToggleTheme={() => setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'))}
      />

      <main className="app-main">
        {activeView === 'compatibility' ? (
          <>
            <header className="page-hero">
              <h1>Kompatibilität und Grenzen</h1>
              <p>Was im Lab geprüft ist, was blockiert und wie der Rückweg aussieht.</p>
            </header>
            <CompatibilityAndLimits />
          </>
        ) : activeView === 'download' ? (
          <>
            <header className="page-hero">
              <h1>Download-Hub</h1>
              <p>Den lokalen Runner für echte Migrationen per Docker starten.</p>
            </header>
            <DownloadHub />
          </>
        ) : mode === 'offline' && offlineAdapter ? (
          <>
            <section className="page-hero">
              <h1>VMware-zu-Proxmox-Migrationsplaner</h1>
              <p>Migrationen von VMware vSphere nach Proxmox VE lokal im Browser planen.</p>
            </section>
            <OfflinePlanner
              adapter={offlineAdapter}
              wasmReady={wasmReady}
              wasmError={wasmError}
              onOpenCompatibility={() => setActiveView('compatibility')}
            />
          </>
        ) : runnerApi ? (
          <RunnerApp
            api={runnerApi}
            activeTab={activeView === 'dashboard' ? 'dashboard' : 'wizard'}
            onSwitchTab={(tab) => setActiveView(tab)}
          />
        ) : null}
      </main>

      <footer className="app-footer">
        <div className="container app-footer-inner">
          <div>
            ZeroLog Migrate · {mode === 'offline' ? 'Offline-Planer' : 'lokaler Runner auf 127.0.0.1'}
            {coreVersion ? (
              <>
                {' '}
                · <code data-testid="core-version-badge">Core {coreVersion}</code>
              </>
            ) : null}{' '}
            · Schema v1
          </div>
          <div className="footer-links">
            <a href="https://zerolog.ch" target="_blank" rel="noopener noreferrer">
              zerolog.ch
            </a>
            <a
              href="https://github.com/ZerologCH/zerolog-migrate/blob/main/LICENSE"
              target="_blank"
              rel="noopener noreferrer"
            >
              MIT-Lizenz
            </a>
            <a
              href="https://github.com/ZerologCH/zerolog-migrate"
              target="_blank"
              rel="noopener noreferrer"
              data-testid="footer-github-link"
            >
              GitHub
            </a>
            <a
              href="https://github.com/ZerologCH/zerolog-migrate/commits/main"
              target="_blank"
              rel="noopener noreferrer"
              data-testid="footer-changelog-link"
            >
              Changelog
            </a>
            <a
              href="https://github.com/ZerologCH/zerolog-migrate/issues"
              target="_blank"
              rel="noopener noreferrer"
              data-testid="footer-issues-link"
            >
              Fehler melden
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
};

export default App;
