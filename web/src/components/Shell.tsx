import { useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import { errorText } from '../api/client';
import type { Overview } from '../api/types';
import { formatNumber } from '../lib/format';
import { severities } from '../lib/labels';
import { useSession, useSessionStatus } from '../lib/session';
import { useApi } from '../lib/useApi';
import { workOf } from '../lib/work';
import { useFeedback } from './Dialog';
import { ErrorBoundary } from './ErrorBoundary';
import {
  IconClose,
  IconFindings,
  IconMenu,
  IconOverview,
  IconSearch,
  IconSettings,
  IconShield,
  IconSignOut,
  IconUser,
  IconWorkloads,
} from './icons';

type Count = (o: Overview) => number;

const navigation: { to: string; label: string; icon: typeof IconOverview; also?: string[]; count?: Count }[] = [
  { to: '/', label: 'Home', icon: IconOverview },
  { to: '/workloads', label: 'Machines', icon: IconWorkloads, also: ['/snapshots', '/sources'] },
  {
    to: '/findings',
    label: 'Findings',
    icon: IconFindings,
    count: (o) => severities.reduce((n, s) => n + (o.summary.open_findings[s] ?? 0), 0),
  },
  { to: '/search', label: 'Search', icon: IconSearch, also: ['/hunts'] },
  { to: '/protection', label: 'Protection', icon: IconShield, also: ['/rules', '/settings/notifications'] },
];

export function Wordmark() {
  return (
    <span className="wordmark">
      <img src="/mark.svg" alt="" width="42" height="28" />
      <span translate="no">
        snap<b>hound</b>
      </span>
    </span>
  );
}

function Navigation({ overview }: { overview: Overview | null | undefined }) {
  const { pathname } = useLocation();
  const { user } = useSession();
  const { signOut } = useSessionStatus();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const work = overview ? workOf(overview) : null;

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
        <ul>
          {navigation.map(({ to, label, icon: Icon, also, count }) => {
            const n = overview && count ? count(overview) : 0;
            return (
              <li key={to}>
                <NavLink
                  to={to}
                  end={to === '/'}
                  className={({ isActive }) => (isActive || also?.some((p) => pathname.startsWith(p)) ? 'nav-link is-active' : 'nav-link')}
                >
                  <Icon />
                  {label}
                  {n > 0 && <span className="nav-count">{formatNumber(n)}</span>}
                </NavLink>
              </li>
            );
          })}
        </ul>
      </nav>
      <div className="user-menu">
        {work && (
          <Link to="/" className="nav-work" title="Snaphound is reading backups">
            <span className="working-pulse" aria-hidden="true" />
            Reading {formatNumber(work.done)} of {formatNumber(work.total)}
          </Link>
        )}
        <Link to="/settings/account" className="user-id" title="Account settings">
          <IconUser />
          <span>
            <span className="user-name">{user.username}</span>
            <span className="user-role">{user.role === 'admin' ? 'Administrator' : 'Viewer, read-only'}</span>
          </span>
        </Link>
        <Link to="/settings/account" className="icon-btn" aria-label="Settings" title="Settings">
          <IconSettings size={18} />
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
  const overview = useApi<Overview>('/overview', { poll: 30_000 });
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
        <Link to="/search" className="icon-btn find-link" aria-label="Search" title="Search">
          <IconSearch size={18} />
        </Link>
      </div>
      <div className="masthead">
        <Link to="/" className="masthead-brand" aria-label="Snaphound overview">
          <Wordmark />
        </Link>
        <Navigation overview={overview.data} />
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
          <Navigation overview={overview.data} />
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
