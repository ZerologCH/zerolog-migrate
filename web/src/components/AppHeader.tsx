import React, { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Github, Menu, Moon, Sun, X } from 'lucide-react';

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
}

const REPO_URL = 'https://github.com/ZerologCH/zerolog-migrate';

// Kopfzeile im Aufbau des ZeroLog Network Converter: Marke links, Segment-Navigation
// in der Mitte (ab 1024 px), rechts Quellcode, Thema und auf schmalen Bildschirmen das Menue.
export const AppHeader: React.FC<AppHeaderProps> = ({
  mode,
  activeView,
  navItems,
  onSelectView,
  theme,
  onToggleTheme,
}) => {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const closeButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!menuOpen) return undefined;
    closeButtonRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuOpen(false);
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      menuButtonRef.current?.focus();
    };
  }, [menuOpen]);

  const select = (id: string) => {
    onSelectView(id);
    setMenuOpen(false);
  };

  const themeLabel = theme === 'dark' ? 'Helles Design' : 'Dunkles Design';
  const homeId = navItems[0]?.id;

  return (
    <header className="app-header">
      <div className="container app-header-inner">
        <button
          type="button"
          className="brand"
          onClick={() => (homeId ? select(homeId) : undefined)}
        >
          <img
            className="brand-mark"
            src={`${import.meta.env.BASE_URL}icon.svg`}
            alt=""
            width={34}
            height={34}
          />
          <span className="brand-name">ZeroLog</span>{' '}
          <span className="brand-sep" aria-hidden="true" />
          <span className="brand-sub">{mode === 'offline' ? 'Migrate' : 'Migrate Runner'}</span>
        </button>

        <nav className="header-nav" aria-label="Hauptnavigation">
          <div className="segmented">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                className="segmented-item"
                aria-current={activeView === item.id ? 'page' : undefined}
                onClick={() => select(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
        </nav>

        <div className="header-actions">
          <a
            href={REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="btn hide-xs"
            data-testid="header-github-link"
            title="Quellcode auf GitHub, MIT-Lizenz"
          >
            <Github className="icon" aria-hidden="true" />
            <span>GitHub</span>
            <span className="sr-only">, Quellcode unter MIT-Lizenz</span>
          </a>

          <button
            type="button"
            className="icon-btn"
            onClick={onToggleTheme}
            aria-pressed={theme === 'dark'}
            aria-label={themeLabel}
            title={themeLabel}
            data-testid="theme-toggle"
          >
            {theme === 'dark' ? (
              <Moon className="icon" aria-hidden="true" />
            ) : (
              <Sun className="icon" aria-hidden="true" />
            )}
          </button>

          <button
            ref={menuButtonRef}
            type="button"
            className="icon-btn only-mobile"
            onClick={() => setMenuOpen(true)}
            aria-label="Menü öffnen"
            aria-expanded={menuOpen}
            aria-controls="mobile-menu"
          >
            <Menu className="icon-lg" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Portal: backdrop-filter der Kopfzeile wuerde sonst zum Bezugsrahmen von position:fixed. */}
      {menuOpen ? createPortal(
        <div className="drawer" role="dialog" aria-modal="true" aria-label="Menü" id="mobile-menu">
          <button
            type="button"
            className="drawer-backdrop"
            aria-label="Menü schliessen"
            tabIndex={-1}
            onClick={() => setMenuOpen(false)}
          />
          <div className="drawer-panel">
            <div className="drawer-head">
              <span>ZeroLog Migrate</span>
              <button
                ref={closeButtonRef}
                type="button"
                className="icon-btn"
                onClick={() => setMenuOpen(false)}
                aria-label="Menü schliessen"
              >
                <X className="icon" aria-hidden="true" />
              </button>
            </div>
            <nav className="drawer-nav" aria-label="Hauptnavigation mobil">
              {navItems.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className="drawer-link"
                  aria-current={activeView === item.id ? 'page' : undefined}
                  onClick={() => select(item.id)}
                >
                  {item.label}
                </button>
              ))}
            </nav>
            <div className="drawer-foot">
              <a className="btn btn-block" href={REPO_URL} target="_blank" rel="noopener noreferrer">
                <Github className="icon" aria-hidden="true" />
                Quellcode auf GitHub (MIT)
              </a>
            </div>
          </div>
        </div>,
        document.body,
      ) : null}
    </header>
  );
};
