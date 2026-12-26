const integer = new Intl.NumberFormat('en-US');
const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });

export function formatNumber(n: number | undefined | null): string {
  return n === undefined || n === null ? '–' : integer.format(n);
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${formatNumber(n)} ${n === 1 ? one : many}`;
}

export function formatBytes(n: number | undefined | null): string {
  if (n === undefined || n === null || n < 0) return '–';
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let value = n;
  let unit = -1;
  do {
    value /= 1024;
    unit++;
  } while (value >= 1024 && unit < units.length - 1);
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${units[unit]}`;
}

/** Formats a fraction as a percentage; small non-zero shares stay visible. */
export function formatShare(fraction: number | undefined | null): string {
  if (fraction === undefined || fraction === null) return '–';
  const p = fraction * 100;
  if (p === 0) return '0%';
  if (p < 0.1) return '<0.1%';
  return `${p >= 99.95 || p >= 100 ? Math.round(p) : p.toFixed(1)}%`;
}

export function formatDuration(ms: number | undefined | null): string {
  if (ms === undefined || ms === null) return '–';
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${Math.round(s % 60)} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

export function formatUptime(sec: number): string {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${plural(d, 'day')} ${h} h`;
  if (h > 0) return `${h} h ${m} min`;
  return m > 0 ? `${m} min` : 'less than a minute';
}

const pad = (n: number) => String(n).padStart(2, '0');

export function formatDate(iso: string): string {
  const d = new Date(iso);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

const dayName = new Intl.DateTimeFormat('en-US', { month: 'long', day: 'numeric' });
const dayNameYear = new Intl.DateTimeFormat('en-US', { month: 'long', day: 'numeric', year: 'numeric' });
const dayShort = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric' });

/** A day in words, with the year only if it is not the current one. */
export function formatDay(iso: string): string {
  const d = new Date(iso);
  return (d.getFullYear() === new Date().getFullYear() ? dayName : dayNameYear).format(d);
}

export function formatDayShort(iso: string): string {
  return dayShort.format(new Date(iso));
}

/** Whole calendar days since a moment. */
export function daysSince(iso: string, now = Date.now()): number {
  return Math.max(0, -calendarDays(iso, now));
}

export function formatTime(iso: string): string {
  const d = new Date(iso);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

const dayShortYear = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric', year: 'numeric' });

/** Day and time as lists show them, with the year only if it is not the current one. */
export function formatDateTime(iso: string): string {
  const d = new Date(iso);
  return `${(d.getFullYear() === new Date().getFullYear() ? dayShort : dayShortYear).format(d)}, ${formatTime(iso)}`;
}

export function formatFullTime(iso: string): string {
  return new Date(iso).toLocaleString('en-GB', { dateStyle: 'full', timeStyle: 'long' });
}

/** Whole calendar days between two moments, so that "yesterday" means the previous date. */
function calendarDays(iso: string, now: number): number {
  const midnight = (t: string | number) => new Date(t).setHours(0, 0, 0, 0);
  return Math.round((midnight(iso) - midnight(now)) / 86_400_000);
}

export function formatRelative(iso: string, now = Date.now()): string {
  const diff = (new Date(iso).getTime() - now) / 1000;
  const abs = Math.abs(diff);
  if (abs < 45) return 'just now';
  if (abs < 3600) return relative.format(Math.round(diff / 60) || -1, 'minute');
  if (abs < 86400 || calendarDays(iso, now) === 0) return relative.format(Math.round(diff / 3600), 'hour');
  if (abs < 86400 * 45) return relative.format(calendarDays(iso, now), 'day');
  if (abs < 86400 * 365) return relative.format(Math.round(diff / (86400 * 30.4)), 'month');
  return relative.format(Math.round(diff / (86400 * 365)), 'year');
}

export function formatInterval(sec: number): string {
  if (sec % 86400 === 0) return sec === 86400 ? 'every 24 hours' : `every ${sec / 86400} days`;
  if (sec % 3600 === 0) return sec === 3600 ? 'every hour' : `every ${sec / 3600} hours`;
  return `every ${Math.round(sec / 60)} minutes`;
}

/** A measured interval, rounded to what a schedule looks like. */
export function formatRhythm(sec: number): string {
  const hours = Math.round(sec / 3600);
  if (hours <= 1) return 'every hour';
  if (hours < 22) return `every ${hours} hours`;
  if (hours <= 26) return 'every day';
  return `every ${Math.round(hours / 24)} days`;
}

/** Turns a snake_case key into a label. */
export function humanize(key: string): string {
  const s = key.replace(/[_-]+/g, ' ').trim();
  return s.charAt(0).toUpperCase() + s.slice(1);
}
