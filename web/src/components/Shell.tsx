import { useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import { errorText } from '../api/client';
import { useSession, useSessionStatus } from '../lib/session';
import { useFeedback } from './Dialog';
import { ErrorBoundary } from './ErrorBoundary';
import {
  IconClose,
  IconFindings,
  IconHunt,
  IconMenu,
  IconOverview,
  IconRules,
  IconSearch,
  IconSettings,
  IconSignOut,
  IconSources,
  IconUser,
  IconWorkloads,
} from './icons';

const navigation = [
  [
    { to: '/', label: 'Overview', icon: IconOverview },
    { to: '/workloads', label: 'Workloads', icon: IconWorkloads, also: '/snapshots' },
    { to: '/findings', label: 'Findings', icon: IconFindings },
  ],
  [
    { to: '/hunts', label: 'Hunts', icon: IconHunt },
    { to: '/search', label: 'Search', icon: IconSearch },
  ],
  [
    { to: '/sources', label: 'Sources', icon: IconSources },
    { to: '/rules', label: 'Rules', icon: IconRules },
    { to: '/settings', label: 'Settings', icon: IconSettings },
  ],
];

export function Wordmark() {
  return (
    <span className="wordmark">
      <img src="/mark.svg" alt="" width="28" height="28" />
      <span translate="no">
        snap<b>hound</b>
      </span>
    </span>
  );
}

function Navigation() {
  const { pathname } = useLocation();
  const { user } = useSession();
  const { signOut } = useSessionStatus();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);

  const leave = async () => {
    setBusy(true);
    try {
      await signOut();
    } catch (err) {
      toast(errorText(err), 'error');
      setBusy(false);
    }
  };

  return (
    <>
      <nav className="nav" aria-label="Main">
        {navigation.map((group, i) => (
          <ul key={i}>
            {group.map(({ to, label, icon: Icon, ...item }) => (
              <li key={to}>
                <NavLink
                  to={to}
                  end={to === '/'}
                  className={({ isActive }) =>
                    isActive || ('also' in item && item.also && pathname.startsWith(item.also)) ? 'nav-link is-active' : 'nav-link'
                  }
                >
                  <Icon />
                  {label}
                </NavLink>
              </li>
            ))}
          </ul>
        ))}
      </nav>
      <div className="user-menu">
        <Link to="/settings/account" className="user-id" title="Account settings">
          <IconUser />
          <span>
            <span className="user-name">{user.username}</span>
            <span className="user-role">{user.role === 'admin' ? 'Administrator' : 'Viewer, read-only'}</span>
          </span>
        </Link>
        <button type="button" className="icon-btn" onClick={leave} disabled={busy} aria-label="Sign out" title="Sign out">
          <IconSignOut />
        </button>
      </div>
    </>
  );
}

export function Shell() {
  const { pathname } = useLocation();
  const drawer = useRef<HTMLDialogElement>(null);
  const main = useRef<HTMLElement>(null);
  const previous = useRef(pathname);

  useEffect(() => {
    if (previous.current === pathname) return;
    previous.current = pathname;
    drawer.current?.close();
    window.scrollTo(0, 0);
    // Announce the new page to assistive technology by moving focus to it,
    // unless the page has already focused one of its own controls.
    if (!main.current?.contains(document.activeElement)) main.current?.focus({ preventScroll: true });
  }, [pathname]);

  return (
    <div className="shell">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <div className="topbar">
        <button type="button" className="icon-btn" aria-label="Open menu" onClick={() => drawer.current?.showModal()}>
          <IconMenu size={18} />
        </button>
        <Link to="/" aria-label="Snaphound overview">
          <Wordmark />
        </Link>
      </div>
      <div className="sidebar">
        <Link to="/" className="sidebar-brand" aria-label="Snaphound overview">
          <Wordmark />
        </Link>
        <Navigation />
      </div>
      <dialog
        ref={drawer}
        className="nav-drawer"
        aria-label="Menu"
        onClick={(e) => {
          if (e.target === e.currentTarget || (e.target as Element).closest('a')) drawer.current?.close();
        }}
      >
        <div className="nav-drawer-box">
          <div className="nav-drawer-head">
            <Wordmark />
            <button type="button" className="icon-btn" aria-label="Close menu" onClick={() => drawer.current?.close()}>
              <IconClose />
            </button>
          </div>
          <Navigation />
        </div>
      </dialog>
      <main id="main" ref={main} tabIndex={-1}>
        <ErrorBoundary key={pathname}>
          <Outlet />
        </ErrorBoundary>
      </main>
    </div>
  );
}
