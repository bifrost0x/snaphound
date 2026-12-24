import type { Night, Verdict, Workload } from '../api/types';
import { formatDate } from './format';

/** How a backup is drawn. The one to go back to stands out from the clean ones. */
export type Look = 'clean' | 'best' | 'suspicious' | 'infected' | 'unread' | 'waiting';

export interface Ring extends Night {
  look: Look;
  /** Another ring has the same date, so that only the time tells them apart. */
  shared: boolean;
}

/** Minutes east of UTC, which the server needs to split backups into days. */
export const timezone = () => -new Date().getTimezoneOffset();

function look(n: Night, best: number | null): Look {
  if (n.id === best) return 'best';
  if (n.state === 'pending' || n.state === 'scanning') return 'waiting';
  if (n.state !== 'scanned' || n.verdict === 'unknown') return 'unread';
  return n.verdict;
}

/**
 * The backups of a workload from the oldest to the newest. The last clean one
 * is always among them, even if it is older than the rest or shares its day
 * with a worse one.
 */
export function ringsOf(w: Workload, nights: Night[]): Ring[] {
  const list = [...nights];
  if (w.last_clean_id !== null && w.last_clean_at && !list.some((n) => n.id === w.last_clean_id)) {
    list.push({
      id: w.last_clean_id,
      taken_at: w.last_clean_at,
      count: 1,
      state: 'scanned',
      verdict: 'clean',
      churn: null,
      files: null,
      gone: false,
    });
    list.sort((a, b) => Date.parse(a.taken_at) - Date.parse(b.taken_at));
  }
  const day = (n: Night | undefined) => n && formatDate(n.taken_at);
  return list.map((n, i) => ({
    ...n,
    look: look(n, w.last_clean_id),
    shared: day(n) === day(list[i - 1]) || day(n) === day(list[i + 1]),
  }));
}

export function looksOf(verdicts: Verdict[]): Look[] {
  const best = verdicts.lastIndexOf('clean');
  return verdicts.map((v, i) => (i === best ? 'best' : v === 'unknown' ? 'unread' : v));
}

/** The heart is older than any backup shown; it is only wood once something was read. */
export const coreLook = (first: Look): Look => (first === 'waiting' || first === 'unread' ? first : 'clean');

const FULL = 2 * Math.PI;

/** The outline of a trunk: irregular, but always the same for a workload. */
export function outline(seed: number): (angle: number) => number {
  let s = ((seed * 7919) % 2147483646) + 1;
  const next = () => (s = (s * 16807) % 2147483647) / 2147483647;
  for (let i = 0; i < 5; i++) next();
  const waves = Array.from({ length: 7 }, (_, i) => ({
    k: i + 2,
    size: ((next() - 0.5) * 0.11) / Math.sqrt(i + 1),
    phase: next() * FULL,
  }));
  const wave = (a: number) => waves.reduce((sum, w) => sum + w.size * Math.sin(w.k * a + w.phase), 0);
  let top = 0;
  for (let i = 0; i < 200; i++) top = Math.max(top, wave((i / 200) * FULL));
  return (a) => wave(a) - top;
}

/** The inner rings of a trunk are rounder than its edge. */
export function radiusAt(shape: (angle: number) => number, radius: number, edge: number, angle: number): number {
  return radius * (1 + shape(angle) * Math.min(1, 0.35 + radius / edge));
}

export function ringPath(shape: (angle: number) => number, radius: number, edge: number, steps = 120): string {
  let d = '';
  for (let i = 0; i < steps; i++) {
    const a = (i / steps) * FULL;
    const r = radiusAt(shape, radius, edge, a);
    d += `${i ? 'L' : 'M'}${(r * Math.cos(a)).toFixed(1)} ${(r * Math.sin(a)).toFixed(1)}`;
  }
  return `${d}Z`;
}

/** Inner and outer radius of each ring; the more changed, the wider it is. */
export function ringRadii(churn: (number | null)[], core: number, edge: number): { from: number; to: number }[] {
  const widths = churn.map((c) => 1 + 2.2 * Math.sqrt(Math.min(1, Math.max(0, c ?? 0))));
  const unit = (edge - core) / widths.reduce((a, b) => a + b, 0);
  let r = core;
  return widths.map((w) => {
    const from = r;
    r += w * unit;
    return { from, to: r };
  });
}
