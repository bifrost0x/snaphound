import {
  useEffect,
  useId,
  useRef,
  useState,
  useSyncExternalStore,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from 'react';
import { Link, type LinkProps } from 'react-router-dom';
import { errorText } from '../api/client';
import type { FindingStatus, HuntState, Severity, SnapshotState, Verdict, Workload } from '../api/types';
import { formatDateTime, formatFullTime, formatNumber, formatRelative } from '../lib/format';
import { huntStateLabel, severityLabel, stateLabel, statusLabel, verdictLabel } from '../lib/labels';
import { Hound } from './Hound';
import { Scene, type Tone } from './Scene';
import {
  IconCheck,
  IconChevronLeft,
  IconChevronRight,
  IconClock,
  IconCopy,
  IconInfected,
  IconInfo,
  IconSkip,
  IconSync,
  IconTick,
  IconUnknown,
  IconWarning,
} from './icons';

type Variant = 'default' | 'primary' | 'danger' | 'ghost';

function buttonClass(variant: Variant, small?: boolean) {
  return `btn btn-${variant}${small ? ' btn-sm' : ''}`;
}

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  small?: boolean;
  busy?: boolean;
}

export function Button({ variant = 'default', small, busy, disabled, children, type = 'button', ...rest }: ButtonProps) {
  return (
    <button {...rest} type={type} className={buttonClass(variant, small)} disabled={disabled || busy} aria-busy={busy || undefined}>
      {busy && <span className="btn-busy" aria-hidden="true" />}
      {children}
    </button>
  );
}

export function ButtonLink({ variant = 'default', small, ...rest }: LinkProps & { variant?: Variant; small?: boolean }) {
  return <Link {...rest} className={buttonClass(variant, small)} />;
}

const verdictIcon = { clean: IconCheck, suspicious: IconWarning, infected: IconInfected, unknown: IconUnknown };

/** Verdict of the newest scanned snapshot, or that there is none yet. */
export function WorkloadBadge({ workload: w }: { workload: Workload }) {
  if (w.latest_id !== null) return <VerdictBadge verdict={w.verdict} />;
  return (
    <span className="badge verdict-unknown">
      <IconClock size={14} />
      Not scanned yet
    </span>
  );
}

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  const Icon = verdictIcon[verdict] ?? IconUnknown;
  return (
    <span className={`badge verdict-${verdict}`}>
      <Icon size={14} />
      {verdictLabel[verdict] ?? verdict}
    </span>
  );
}

/** A clean verdict covers less for disk images than for files. */
export function ImageScopeNote() {
  return <p className="help">Disk images are checked for unusual change and encryption patterns only, not for malware signatures.</p>;
}

/** A snapshot shows its verdict once scanned and its queue state before that. */
export function SnapshotBadge({ state, verdict }: { state: SnapshotState; verdict: Verdict }) {
  if (state === 'scanned') return <VerdictBadge verdict={verdict} />;
  const Icon = { pending: IconClock, scanning: IconSync, failed: IconWarning, skipped: IconSkip }[state] ?? IconUnknown;
  return (
    <span className={`badge state-${state}`}>
      <Icon size={14} />
      {stateLabel[state] ?? state}
    </span>
  );
}

const severityLevel: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export function SeverityBadge({ severity }: { severity: Severity }) {
  const level = severityLevel[severity] ?? 0;
  return (
    <span className={`severity severity-${severity}`}>
      <svg className="severity-bars" viewBox="0 0 14 12" width="14" height="12" aria-hidden="true">
        {[1, 2, 3, 4].map((n) => (
          <rect key={n} x={(n - 1) * 3.7} y={12 - n * 3} width="2.6" height={n * 3} rx="0.6" className={n <= level ? 'on' : 'off'} />
        ))}
      </svg>
      {severityLabel[severity] ?? severity}
    </span>
  );
}

export function StatusTag({ status }: { status: FindingStatus }) {
  return <span className={`tag tag-${status}`}>{statusLabel[status] ?? status}</span>;
}

export function HuntStateTag({ state }: { state: HuntState }) {
  const Icon = { queued: IconClock, running: IconSync, done: IconTick, failed: IconWarning, cancelled: IconSkip }[state] ?? IconUnknown;
  return (
    <span className={`tag tag-hunt-${state}`}>
      <Icon size={13} />
      {huntStateLabel[state] ?? state}
    </span>
  );
}

let clock = Date.now();
const clockListeners = new Set<() => void>();
let clockTimer: number | undefined;

function subscribeClock(fn: () => void) {
  clockListeners.add(fn);
  clockTimer ??= window.setInterval(() => {
    clock = Date.now();
    clockListeners.forEach((l) => l());
  }, 30_000);
  return () => {
    clockListeners.delete(fn);
    if (clockListeners.size === 0) {
      window.clearInterval(clockTimer);
      clockTimer = undefined;
    }
  };
}

export function RelativeTime({ value, fallback = 'never' }: { value: string | null | undefined; fallback?: string }) {
  const now = useSyncExternalStore(subscribeClock, () => clock);
  if (!value) return <>{fallback}</>;
  return (
    <time dateTime={value} title={formatFullTime(value)}>
      {formatRelative(value, Math.max(now, Date.now()))}
    </time>
  );
}

export function DateTime({ value }: { value: string }) {
  return (
    <time className="num" dateTime={value} title={formatFullTime(value)}>
      {formatDateTime(value)}
    </time>
  );
}

export function CopyButton({ text, label = 'Copy', target }: { text: string; label?: string; target?: () => HTMLElement | null }) {
  const [state, setState] = useState<'idle' | 'copied' | 'manual'>('idle');
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  const copy = async () => {
    window.clearTimeout(timer.current);
    let ok = false;
    try {
      // navigator.clipboard does not exist on plain HTTP outside localhost.
      if (navigator.clipboard) {
        await navigator.clipboard.writeText(text);
        ok = true;
      }
    } catch {
      ok = false;
    }
    if (!ok) {
      const el = target?.();
      if (el) {
        window.getSelection()?.selectAllChildren(el);
        try {
          ok = document.execCommand('copy');
        } catch {
          ok = false;
        }
      }
    }
    setState(ok ? 'copied' : 'manual');
    timer.current = window.setTimeout(() => setState('idle'), 2500);
  };

  return (
    <Button small onClick={copy}>
      {state === 'copied' ? <IconTick size={14} /> : <IconCopy size={14} />}
      <span aria-live="polite">{state === 'copied' ? 'Copied' : state === 'manual' ? 'Press Ctrl+C' : label}</span>
    </Button>
  );
}

export function CodeBox({ text, copyLabel }: { text: string; copyLabel?: string }) {
  const ref = useRef<HTMLElement>(null);
  return (
    <div className="codebox">
      <code ref={ref} tabIndex={0}>
        {text}
      </code>
      <CopyButton text={text} label={copyLabel} target={() => ref.current} />
    </div>
  );
}

export function Notice({
  tone = 'info',
  title,
  children,
  action,
}: {
  tone?: 'info' | 'warning' | 'error' | 'success';
  title?: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  const Icon = { info: IconInfo, warning: IconWarning, error: IconInfected, success: IconCheck }[tone];
  return (
    <div className={`notice notice-${tone}`} role={tone === 'error' ? 'alert' : undefined}>
      <Icon />
      <div className="notice-body">
        {title && <strong>{title}</strong>}
        {children && <div>{children}</div>}
      </div>
      {action}
    </div>
  );
}

export function ErrorNotice({ error, title, onRetry }: { error: unknown; title?: string; onRetry?: () => void }) {
  return (
    <Notice
      tone="error"
      title={title}
      action={
        onRetry && (
          <Button small onClick={onRetry}>
            Try again
          </Button>
        )
      }
    >
      <span className="verbatim">{errorText(error)}</span>
    </Notice>
  );
}

export function Skeleton({ rows = 4, tall }: { rows?: number; tall?: boolean }) {
  return (
    <div className="skeleton" role="status">
      <span className="visually-hidden">Loading</span>
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} className={`skeleton-row${tall ? ' tall' : ''}`} />
      ))}
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="empty">
      <h2>{title}</h2>
      {children && <p>{children}</p>}
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}

interface AsyncProps<T> {
  state: { data: T | undefined; error: unknown; loading: boolean; reload: () => void };
  skeleton?: ReactNode;
  children: (data: T) => ReactNode;
}

/** Renders loading, error and loaded states of a request the same way everywhere. */
export function Async<T>({ state, skeleton, children }: AsyncProps<T>) {
  if (state.data === undefined) {
    if (state.error) return <ErrorNotice error={state.error} title="This could not be loaded" onRetry={state.reload} />;
    return <>{skeleton ?? <Skeleton />}</>;
  }
  return (
    <>
      {state.error !== undefined && (
        <ErrorNotice error={state.error} title="Showing earlier data; the last refresh failed" onRetry={state.reload} />
      )}
      <div className={state.loading ? 'stack is-stale' : 'stack'} aria-busy={state.loading || undefined}>
        {children(state.data)}
      </div>
    </>
  );
}

/** Names the browser tab for pages that bring their own heading. */
export function PageTitle({ children }: { children: string }) {
  useEffect(() => {
    document.title = `${children} – Snaphound`;
  }, [children]);
  return null;
}

/**
 * The head of a page, in the same landscape as the home page. Its colour says
 * how the backups are, or nothing where the page is not about that.
 */
export function PageHeader({
  title,
  documentTitle,
  description,
  actions,
  breadcrumb,
  badge,
  tone = 'none',
  hound,
  trail,
}: {
  title: ReactNode;
  documentTitle?: string;
  description?: ReactNode;
  actions?: ReactNode;
  breadcrumb?: ReactNode;
  badge?: ReactNode;
  tone?: Tone;
  /** Shows the hound; it points where something is wrong. */
  hound?: boolean;
  trail?: ReactNode;
}) {
  const name = documentTitle ?? (typeof title === 'string' ? title : '');
  useEffect(() => {
    document.title = name ? `${name} – Snaphound` : 'Snaphound';
  }, [name]);
  return (
    <Scene tone={tone}>
      <header className={hound ? 'page-header has-hound' : 'page-header'}>
        <div className="page-header-text">
          {breadcrumb && (
            <nav className="breadcrumb" aria-label="Breadcrumb">
              {breadcrumb}
            </nav>
          )}
          <div className="page-title">
            <h1>{title}</h1>
            {badge}
          </div>
          {description && <div className="page-description">{description}</div>}
          {trail}
          {actions && <div className="button-row">{actions}</div>}
        </div>
        {hound && <Hound className="hound-page" pointing={tone === 'bad'} collar={tone} />}
      </header>
    </Scene>
  );
}

export function Panel({
  title,
  actions,
  children,
  flush,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  flush?: boolean;
}) {
  return (
    <section className="panel">
      {(title || actions) && (
        <div className="panel-head">
          {title && <h2>{title}</h2>}
          {actions}
        </div>
      )}
      <div className={flush ? undefined : 'panel-body'}>{children}</div>
    </section>
  );
}

interface FieldProps {
  label: ReactNode;
  help?: ReactNode;
  optional?: boolean;
  children: (ids: { id: string; 'aria-describedby'?: string }) => ReactNode;
}

export function Field({ label, help, optional, children }: FieldProps) {
  const id = useId();
  const helpId = `${id}-help`;
  return (
    <div className="field">
      <label htmlFor={id}>
        {label}
        {optional && <span className="optional"> optional</span>}
      </label>
      {children({ id, 'aria-describedby': help ? helpId : undefined })}
      {help && (
        <p className="help" id={helpId}>
          {help}
        </p>
      )}
    </div>
  );
}

type Labelled = { label: ReactNode; help?: ReactNode; optional?: boolean };

export function TextField({ label, help, optional, mono, ...rest }: Labelled & { mono?: boolean } & InputHTMLAttributes<HTMLInputElement>) {
  return (
    <Field label={label} help={help} optional={optional}>
      {(ids) => <input {...rest} {...ids} className={mono ? 'input mono' : 'input'} />}
    </Field>
  );
}

export function TextArea({
  label,
  help,
  optional,
  mono,
  ...rest
}: Labelled & { mono?: boolean } & TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <Field label={label} help={help} optional={optional}>
      {(ids) => <textarea {...rest} {...ids} className={mono ? 'input mono' : 'input'} spellCheck={mono ? false : rest.spellCheck} />}
    </Field>
  );
}

export function SelectField({ label, help, optional, children, ...rest }: Labelled & SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <Field label={label} help={help} optional={optional}>
      {(ids) => (
        <select {...rest} {...ids} className="input">
          {children}
        </select>
      )}
    </Field>
  );
}

export function Checkbox({
  label,
  help,
  checked,
  onChange,
  disabled,
}: {
  label: ReactNode;
  help?: ReactNode;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
}) {
  const id = useId();
  return (
    <div className="check">
      <input
        type="checkbox"
        id={id}
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        aria-describedby={help ? `${id}-help` : undefined}
      />
      <div>
        <label htmlFor={id}>{label}</label>
        {help && (
          <p className="help" id={`${id}-help`}>
            {help}
          </p>
        )}
      </div>
    </div>
  );
}

/** An on/off switch that takes effect immediately. */
export function Switch({
  label,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      className="switch"
      disabled={disabled}
      onClick={() => onChange(!checked)}
    >
      <span className="switch-track" aria-hidden="true">
        <span className="switch-thumb" />
      </span>
      <span aria-hidden="true">{checked ? 'On' : 'Off'}</span>
    </button>
  );
}

export interface TabItem {
  key: string;
  label: string;
  count?: number;
  to: LinkProps['to'];
}

/** Tabs that are links, so each one has its own address. */
export function TabNav({ label, items, current }: { label: string; items: TabItem[]; current: string }) {
  return (
    <nav className="tabs" aria-label={label}>
      {items.map((t) => (
        <Link key={t.key} to={t.to} className="tab" aria-current={t.key === current ? 'page' : undefined} preventScrollReset replace>
          {t.label}
          {t.count !== undefined && <span className="tab-count">{formatNumber(t.count)}</span>}
        </Link>
      ))}
    </nav>
  );
}

/** Pagination for lists with a known total, or with only a "there is more" signal. */
export function Pagination({
  offset,
  limit,
  count,
  total,
  onChange,
}: {
  offset: number;
  limit: number;
  count: number;
  total?: number;
  onChange: (offset: number) => void;
}) {
  const more = total === undefined ? count === limit : offset + count < total;
  if (offset === 0 && !more) return null;
  return (
    <nav className="pagination" aria-label="Pages">
      <span className="num">
        {formatNumber(count === 0 ? offset : offset + 1)}–{formatNumber(offset + count)}
        {total !== undefined && ` of ${formatNumber(total)}`}
      </span>
      <Button small disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        <IconChevronLeft size={14} />
        Previous
      </Button>
      <Button small disabled={!more} onClick={() => onChange(offset + limit)}>
        Next
        <IconChevronRight size={14} />
      </Button>
    </nav>
  );
}
