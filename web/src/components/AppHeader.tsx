import React from 'react';

export type AppMode = 'offline' | 'runner';
export type ThemeMode = 'light' | 'dark';

export interface NavItem {
  id: string;
  label: string;
}

interface AppHeaderProps {
  mode: AppMode;
  activeView: string;
  navItems: NavItem[];
  onSelectView: (viewId: string) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
  coreVersion?: string | null;
}

export const AppHeader: React.FC<AppHeaderProps> = ({
  mode,
  activeView,
  navItems,
  onSelectView,
  theme,
  onToggleTheme,
  coreVersion,
}) => {
  return (
    <header className="app-header">
      <div className="app-header-inner">
        <div className="brand-group">
          <svg
            className="brand-mark"
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.75"
            aria-hidden="true"
          >
            <rect x="2.5" y="4" width="7.5" height="16" rx="1.5" />
            <rect x="14" y="4" width="7.5" height="16" rx="1.5" />
            <path d="M10 12h4" />
            <path d="M12.5 9.5L15 12l-2.5 2.5" />
          </svg>
          <div>
            <h1 className="brand-title">ZeroLog Migrate</h1>
          </div>
          <span
            className={mode === 'offline' ? 'badge badge-ok' : 'badge badge-info'}
            data-testid="app-mode-badge"
          >
            {mode === 'offline' ? 'Offline-Planer (0 Upload)' : 'Lokaler Runner'}
          </span>
          {coreVersion ? (
            <span className="badge mono" data-testid="core-version-badge">
              Core {coreVersion}
            </span>
          ) : null}
        </div>

        <div className="header-controls">
          <nav className="header-nav" aria-label="Hauptnavigation">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                className="btn btn-tab"
                aria-current={activeView === item.id ? 'page' : undefined}
                onClick={() => onSelectView(item.id)}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <a
            href="https://github.com/ZerologCH/zerolog-migrate"
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-sm"
            data-testid="header-github-link"
            title="Quellcode auf GitHub (MIT-Lizenz)"
          >
            GitHub · MIT-Lizenz
          </a>

          <button
            type="button"
            className="btn btn-sm"
            onClick={onToggleTheme}
            aria-pressed={theme === 'dark'}
            data-testid="theme-toggle"
          >
            {theme === 'dark' ? 'Heller Modus' : 'Dunkler Modus'}
          </button>
        </div>
      </div>
    </header>
  );
};
