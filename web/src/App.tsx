import { Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom';
import { Shell } from './components/Shell';
import { Button, ButtonLink, Empty, PageHeader } from './components/ui';
import { useIsAdmin, useSessionStatus } from './lib/session';
import { AuthPage, Login, Setup } from './pages/Auth';
import { Findings } from './pages/Findings';
import { HuntDetail, HuntForm, Hunts } from './pages/Hunts';
import { Overview } from './pages/Overview';
import { RuleEditor, Rules } from './pages/Rules';
import { ProtectionPage } from './pages/Protection';
import { Scans } from './pages/Scans';
import { Search } from './pages/Search';
import { SecondFactor, Settings } from './pages/Settings';
import { SnapshotPage } from './pages/Snapshot';
import { SourceEdit, SourceNew } from './pages/Connect';
import { Sources } from './pages/Sources';
import { Start } from './pages/Start';
import { WorkloadPage, Workloads } from './pages/Workloads';

function NotFound() {
  return (
    <>
      <PageHeader title="Page not found" />
      <Empty
        title="There is nothing at this address"
        action={
          <ButtonLink to="/" variant="primary">
            Go to the overview
          </ButtonLink>
        }
      >
        The link may be outdated, or the item it pointed to was deleted.
      </Empty>
    </>
  );
}

/** The server enforces roles; this only explains the refusal up front. */
function AdminOnly() {
  if (useIsAdmin()) return <Outlet />;
  return (
    <>
      <PageHeader title="Administrator role needed" />
      <Empty title="Your account is read-only" action={<ButtonLink to="/">Go to the overview</ButtonLink>}>
        This page changes how Snaphound works, which needs the administrator role. Ask an administrator to make the change or to update your
        role.
      </Empty>
    </>
  );
}

/** All a user sees while an administrator requires a second factor they do not have yet. */
function FactorRequired() {
  const { signOut } = useSessionStatus();
  return (
    <AuthPage title="Set up the second factor" intro="An administrator requires it of everybody. After that you are in.">
      <div className="stack">
        <SecondFactor />
        <div className="button-row">
          <Button onClick={() => void signOut()}>Sign out</Button>
        </div>
      </div>
    </AuthPage>
  );
}

export function App() {
  const { status, refresh } = useSessionStatus();
  const location = useLocation();

  switch (status.state) {
    case 'loading':
      return (
        <div className="boot" role="status">
          <span className="visually-hidden">Loading Snaphound</span>
        </div>
      );
    case 'unreachable':
      return (
        <main className="boot">
          <Empty
            title="Snaphound is not answering"
            action={
              <Button variant="primary" onClick={refresh}>
                Try again
              </Button>
            }
          >
            {status.message}
          </Empty>
        </main>
      );
    case 'setup':
      return (
        <Routes>
          <Route path="/setup" element={<Setup />} />
          <Route path="*" element={<Navigate to="/setup" replace />} />
        </Routes>
      );
    case 'anonymous':
      return (
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="*" element={<Navigate to="/login" replace state={{ from: location.pathname + location.search }} />} />
        </Routes>
      );
  }

  if (status.session.must_set_second_factor) return <FactorRequired />;

  return (
    <Routes>
      <Route path="/login" element={<ReturnToOrigin />} />
      {/* Whoever has just created the administrator goes on with the setup. */}
      <Route path="/setup" element={<Navigate to="/start" replace />} />
      <Route path="/start" element={<Start />} />
      <Route element={<Shell />}>
        <Route index element={<Overview />} />
        <Route path="workloads" element={<Workloads />} />
        <Route path="workloads/:id" element={<WorkloadPage />} />
        <Route path="snapshots/:id" element={<SnapshotPage />} />
        <Route path="findings" element={<Findings />} />
        <Route path="hunts" element={<Hunts />} />
        <Route path="hunts/:id" element={<HuntDetail />} />
        <Route path="scans" element={<Scans />} />
        <Route path="search" element={<Search />} />
        <Route path="sources" element={<Sources />} />
        <Route path="protection" element={<ProtectionPage />} />
        <Route path="rules" element={<Rules />} />
        <Route path="rules/:id" element={<RuleEditor />} />
        <Route element={<AdminOnly />}>
          <Route path="hunts/new" element={<HuntForm />} />
          <Route path="sources/new" element={<SourceNew />} />
          <Route path="sources/:id" element={<SourceEdit />} />
          <Route path="rules/new" element={<RuleEditor />} />
        </Route>
        <Route path="settings" element={<Navigate to="/settings/account" replace />} />
        <Route path="settings/:section" element={<Settings />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}

function ReturnToOrigin() {
  const from = (useLocation().state as { from?: unknown } | null)?.from;
  return <Navigate to={typeof from === 'string' && from !== '/login' ? from : '/'} replace />;
}
