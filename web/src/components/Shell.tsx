import { useEffect, useRef, useState, type FormEvent } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import { errorText } from '../api/client';
import type { Overview } from '../api/types';
import { formatNumber, plural } from '../lib/format';
import { severities } from '../lib/labels';
import { useSession, useSessionStatus } from '../lib/session';
import { useApi } from '../lib/useApi';
import { useFeedback } from './Dialog';
import { ErrorBoundary } from './ErrorBoundary';
import {
  IconBell,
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

type Count = (o: Overview) => number;

const navigation: { to: string; label: string; icon: typeof IconOverview; also?: string; count?: Count }[] = [
  { to: '/', label: 'Overview', icon: IconOverview },
  { to: '/workloads', label: 'Workloads', icon: IconWorkloads, also: '/snapshots', count: (o) => o.summary.workloads },
  { to: '/findings', label: 'Findings', icon: IconFindings, count: (o) => severities.reduce((n, s) => n + (o.summary.open_findings[s] ?? 0), 0) },
  { to: '/hunts', label: 'Hunts', icon: IconHunt },
  { to: '/sources', label: 'Sources', icon: IconSources, count: (o) => o.summary.sources },
  { to: '/rules', label: 'Rules', icon: IconRules },
  { to: '/settings/notifications', label: 'Alerts', icon: IconBell },
  { to: '/settings/account', label: 'Settings', icon: IconSettings, also: '/settings' },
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
                  className={({ isActive }) => (isActive || (also && pathname.startsWith(also) && pathname !== '/settings/notifications') ? 'nav-link is-active' : 'nav-link')}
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

/** The search over all snapshots, on every page. */
function Find({ snapshots }: { snapshots: number }) {
  const navigate = useNavigate();
  const [q, setQ] = useState('');
  const label = snapshots > 0 ? `Find a file in ${plural(snapshots, 'snapshot')}` : 'Find a file';
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!q.trim()) return;
    navigate(`/search?q=${encodeURIComponent(q.trim())}`);
    setQ('');
  };
  return (
    <form className="find" role="search" onSubmit={submit}>
      <IconSearch size={18} />
      <input type="search" aria-label={label} placeholder={label} value={q} onChange={(e) => setQ(e.target.value)} />
    </form>
  );
}

export function Shell() {
  const { pathname } = useLocation();
  const overview = useApi<Overview>('/overview', { poll: 60_000 });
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
        <Find snapshots={overview.data?.summary.scanned ?? 0} />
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
