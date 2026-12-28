import { alarms, machinesOf, type Machine } from '../lib/machines';
import { useEffect, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import { errorText } from '../api/client';
import type { Overview } from '../api/types';
import { formatNumber } from '../lib/format';
import { severities } from '../lib/labels';
import { useIsAdmin, useSession, useSessionStatus } from '../lib/session';
import { useApi } from '../lib/useApi';
import { pauseText } from '../lib/scans';
import { workOf } from '../lib/work';
import { useFeedback } from './Dialog';
import { Land } from './Scene';
import { ErrorBoundary } from './ErrorBoundary';
import {
  IconBell,
  IconClock,
  IconClose,
  IconFindings,
  IconMenu,
  IconOverview,
  IconSearch,
  IconSettings,
  IconShield,
  IconSignOut,
  IconUser,
  IconWarning,
  IconWorkloads,
} from './icons';
import { visibleText } from './text';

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
  { to: '/scans', label: 'Scans', icon: IconClock },
  { to: '/search', label: 'Search', icon: IconSearch, also: ['/hunts'] },
  { to: '/protection', label: 'Protection', icon: IconShield, also: ['/rules', '/settings/notifications'] },
];

export function Wordmark() {
  return (
    <span className="wordmark">
      <img src="/mark.svg" alt="" width="51" height="34" />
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
          <Link to="/scans" className="nav-work" title="Snaphound is reading backups">
            <span className="working-pulse" aria-hidden="true" />
            Reading {formatNumber(work.done)} of {formatNumber(work.total)}
          </Link>
        )}
        <span className="user-id">
          <IconUser />
          <span>
            <span className="user-name">{user.username}</span>
            <span className="user-role">{user.role === 'admin' ? 'Administrator' : 'Viewer, read-only'}</span>
          </span>
        </span>
        <Link to="/settings/account" className="icon-btn" aria-label="Settings" title={`Settings, signed in as ${user.username}`}>
          <IconSettings size={18} />
        </Link>
        <button type="button" className="icon-btn" onClick={leave} disabled={busy} aria-label="Sign out" title="Sign out">
          <IconSignOut />
        </button>
      </div>
    </>
  );
}

/**
 * The alarm on every page that does not show it itself. Home and the page of
 * an affected machine say it in their own heading.
 */
export function AlarmStrip({ overview: o, pathname }: { overview: Overview; pathname: string }) {
  // Findings marked as seen end the alarm, here as on Home.
  const bad = machinesOf(o.workloads).filter(alarms);
  const shown = (w: Machine) => pathname === `/workloads/${w.id}` || pathname === `/workloads/${w.disks?.id}`;
  if (bad.length === 0 || pathname === '/' || bad.some(shown)) return null;
  const one = bad.length === 1 ? bad[0]! : null;
  return (
    <Link className="alarm-strip" to={one ? `/workloads/${one.id}` : '/'}>
      <IconWarning />
      <span>
        <strong>{one ? <span className="name">{visibleText(one.name)}</span> : `${bad.length} machines`}</strong>{' '}
        {one ? (one.verdict === 'infected' ? 'has malware in its backups' : 'has suspicious backups') : 'have malware or suspicious backups'}
      </span>
      <span className="alarm-strip-go">Show the last clean backup</span>
    </Link>
  );
}

/**
 * Says on every page that an alarm would go unheard. It goes away once
 * messages get through, or once somebody says that they are not needed.
 */
function SilenceStrip({ overview: o, pathname }: { overview: Overview; pathname: string }) {
  const isAdmin = useIsAdmin();
  const { alerts, guide, summary } = o;
  const none = alerts.channels === 0 && !guide.skipped.includes('tell') && summary.sources > 0;
  if (!isAdmin || pathname === '/settings/notifications' || !(none || alerts.failing > 0)) return null;
  return (
    <Link className="alarm-strip silence-strip" to={none ? '/start?step=tell' : '/settings/notifications'}>
      <IconBell />
      <span>
        {none ? <strong>Nobody is told when a backup goes bad.</strong> : <strong>Messages do not get through.</strong>}{' '}
        {!none && 'An alarm may not reach you.'}
      </span>
      <span className="alarm-strip-go">{none ? 'Set up messages' : 'Show why'}</span>
    </Link>
  );
}

/** Says on every page that new backups are not read, so that a pause is not forgotten. */
function PauseStrip({ overview: o, pathname }: { overview: Overview; pathname: string }) {
  if (!o.control.paused || pathname === '/scans') return null;
  return (
    <Link className="alarm-strip silence-strip" to="/scans">
      <IconClock />
      <span>
        <strong>Scans are paused {pauseText(o.control)}.</strong>
      </span>
      <span className="alarm-strip-go">Show scans</span>
    </Link>
  );
}

export function Shell() {
  const { pathname } = useLocation();
  const overview = useApi<Overview>('/overview', { poll: (o) => (o?.working.length ? 5_000 : 10_000) });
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
    <div className={overview.data?.working.length ? 'shell is-working' : 'shell'}>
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
      {overview.data && <AlarmStrip overview={overview.data} pathname={pathname} />}
      {overview.data && <SilenceStrip overview={overview.data} pathname={pathname} />}
      {overview.data && <PauseStrip overview={overview.data} pathname={pathname} />}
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
      <div className="horizon">
        <Land />
      </div>
    </div>
  );
}
