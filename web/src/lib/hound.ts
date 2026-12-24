import type { Night, Verdict, Workload } from '../api/types';
import { formatDate } from './format';

/** How a backup is drawn. The one to go back to stands out from the clean ones. */
export type Look = 'clean' | 'best' | 'suspicious' | 'infected' | 'unread' | 'waiting';

export interface Stripe extends Night {
  look: Look;
  /** Another stripe has the same date, so that only the time tells them apart. */
  shared: boolean;
}

/** The name of the reader's time zone, which the server needs to split backups into days. */
export const timezone = () => encodeURIComponent(Intl.DateTimeFormat().resolvedOptions().timeZone ?? 'UTC');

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
export function stripesOf(w: Workload, nights: Night[]): Stripe[] {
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

export const isBad = (look: Look | undefined) => look === 'suspicious' || look === 'infected';

type Point = [number, number];

/** A cut across the body: from the back to the belly, bulging towards the head. */
interface Cut {
  back: Point;
  bulge: Point;
  belly: Point;
}

const f = (points: Point[]) => points.map(([x, y]) => `${x.toFixed(1)} ${y.toFixed(1)}`).join(' ');
const across = (c: Cut) => `M${f([c.back])}Q${f([c.bulge, c.belly])}`;

export interface Figure {
  width: number;
  /** Position and tilt of the head. */
  head: { x: number; y: number; tilt: number; ear: number };
  tail: string;
  body: string;
  farLegs: string[];
  nearLegs: { d: string; stripe: number }[];
  stripes: { coat: string; edges: string; hairs: string; x: number; y: number }[];
}

const REACH = 110;
const RUMP = 96;
const SPINE = 222;

const leg = (x: number) =>
  `M${x - 36} 240C${x - 34} 300 ${x - 20} 326 ${x - 20} 366C${x - 20} 388 ${x - 14} 392 ${x} 392H${x + 42}C${x + 52} 392 ${x + 50} 370 ${x + 30} 368C${x + 22} 350 ${x + 34} 300 ${x + 38} 240Z`;
const raisedLeg = (x: number) =>
  `M${x - 20} 230C${x - 14} 284 ${x + 18} 306 ${x + 58} 304C${x + 66} 304 ${x + 64} 314 ${x + 58} 322C${x + 48} 336 ${x + 30} 340 ${x + 28} 356C${x + 26} 374 ${x + 54} 378 ${x + 66} 366C${x + 76} 354 ${x + 80} 344 ${x + 92} 328C${x + 108} 304 ${x + 98} 278 ${x + 76} 268L${x + 46} 230Z`;

/** The line from the rump along the back and up the neck, by distance. */
function spine(front: number, end: Point) {
  const straight = front - 40 - RUMP;
  const c: Point[] = [[front - 40, SPINE], [front + 36, SPINE], [front + 70, 170], end];
  const neck: { at: number; p: Point }[] = [{ at: straight, p: c[0]! }];
  for (let i = 1; i <= 40; i++) {
    const t = i / 40;
    const u = 1 - t;
    const on = (k: 0 | 1) => u ** 3 * c[0]![k] + 3 * u * u * t * c[1]![k] + 3 * u * t * t * c[2]![k] + t ** 3 * c[3]![k];
    const p: Point = [on(0), on(1)];
    const last = neck[neck.length - 1]!;
    neck.push({ at: last.at + Math.hypot(p[0] - last.p[0], p[1] - last.p[1]), p });
  }
  const point = (s: number): Point => {
    if (s <= straight) return [RUMP + s, SPINE];
    const i = Math.min(
      neck.length - 1,
      neck.findIndex((n) => n.at >= s),
    );
    const [a, b] = i < 1 ? [neck[neck.length - 2]!, neck[neck.length - 1]!] : [neck[i - 1]!, neck[i]!];
    const share = (s - a.at) / (b.at - a.at);
    return [a.p[0] + (b.p[0] - a.p[0]) * share, a.p[1] + (b.p[1] - a.p[1]) * share];
  };
  return { length: neck[neck.length - 1]!.at, point };
}

/**
 * The hound for a list of backups, oldest at the rump. It grows with every
 * backup, and a stripe is the wider the more changed. When it points at a
 * finding it raises its head and a paw.
 */
export function figure(churn: (number | null)[], pointing: boolean): Figure {
  const front = 200 + Math.min(860, 130 + churn.length * 46);
  const head = pointing ? { x: front + 138, y: 52, tilt: -7, ear: 10 } : { x: front + 172, y: 84, tilt: 13, ear: -9 };
  const line = spine(front, [head.x + 6, head.y - 4]);
  const length = line.length - (pointing ? 52 : 70);
  const frame = (s: number) => {
    const [ax, ay] = line.point(Math.max(0, s - 6));
    const [bx, by] = line.point(s + 6);
    const l = Math.hypot(bx - ax, by - ay);
    const [x, y] = line.point(s);
    return { x, y, dx: (bx - ax) / l, dy: (by - ay) / l };
  };
  const cut = (s: number, bend = 32): Cut => {
    const { x, y, dx, dy } = frame(s);
    return {
      back: [x + dy * REACH, y - dx * REACH],
      bulge: [x + dx * bend, y + dy * bend],
      belly: [x - dy * REACH, y + dx * REACH],
    };
  };

  const widths = churn.map((c) => 1 + 1.6 * Math.sqrt(Math.min(1, Math.max(0, c ?? 0))));
  const unit = length / widths.reduce((a, b) => a + b, 0);
  const ends: number[] = [];
  let at = 0;
  const stripes = widths.map((w, i) => {
    const from = at;
    at += w * unit;
    ends.push(at);
    const steps = Math.ceil((at - from) / 14);
    const inner = Array.from({ length: steps + 1 }, (_, k) => cut(from + ((at - from) * k) / steps));
    const [a, b] = [inner[0]!, inner[steps]!];
    const lines = Math.min(6, Math.floor((at - from) / 9));
    const middle = frame((from + at) / 2);
    return {
      coat: `${across(a)}L${f(inner.map((c) => c.belly))}Q${f([b.bulge, b.back])}L${f(inner.map((c) => c.back).reverse())}Z`,
      edges: across(a) + across(b),
      hairs: Array.from({ length: lines }, (_, k) => across(cut(from + ((at - from) * (k + 1)) / (lines + 1), 32 + 6 * Math.sin(k + i)))).join(''),
      // Where a date points to: just inside the back.
      x: middle.x + middle.dy * 66,
      y: middle.y - middle.dx * (middle.x < 180 ? 54 : 66),
    };
  });
  const over = (x: number) => {
    const i = ends.findIndex((e) => x - RUMP <= e);
    return i < 0 ? churn.length - 1 : i;
  };
  const chest = pointing
    ? `${front + 128} ${head.y + 112} ${front + 96} 226 ${front + 82} 262`
    : `${front + 150} ${head.y + 92} ${front + 104} 216 ${front + 82} 262`;
  return {
    width: front + 372,
    head,
    tail: `M132 190C84 172 52 126 ${pointing ? '20 52' : '44 40'}`,
    body: `M120 214C118 164 158 140 214 142C300 146 ${front - 160} 154 ${front - 50} 142C${front} 136 ${front + 34} 112 ${head.x - 34} ${head.y - 42}L${head.x + 34} ${head.y + 44}C${chest}C${front + 66} 306 ${front + 10} 312 ${front - 50} 300C${front - 150} 282 330 276 280 292C214 312 124 306 120 214Z`,
    farLegs: [leg(270), leg(front - 24)],
    nearLegs: [
      { d: leg(196), stripe: over(196) },
      { d: pointing ? raisedLeg(front + 34) : leg(front + 34), stripe: over(front + 30) },
    ],
    stripes,
  };
}
