/**
 * The skeleton of the hound. A pose is a handful of joints; the outline is
 * drawn around them, so that every pose blends into every other one.
 * Lengths are in units of the drawing, y grows downwards, angles are degrees.
 */
export interface Pt {
  x: number;
  y: number;
}

/** A point on the middle line of a limb and how thick the limb is there. */
type Knot = [x: number, y: number, r: number];

export interface Pose {
  hip: Pt;
  chest: Pt;
  /** Direction of the neck and its length. */
  neck: number;
  reach: number;
  /** Tilt of the head against the horizon, positive looks down. */
  head: number;
  ear: number;
  jaw: number;
  /** 0 is open, 1 is closed. */
  lid: number;
  tail: number;
  curl: number;
  /** Paws: near front, near hind, far front, far hind. */
  paws: [Pt, Pt, Pt, Pt];
  /** How far the hind feet lie flat: 0 stands on the toes, 1 sits on them. */
  flat: number;
  /** The ribs, breathing. */
  breath: number;
}

export const GROUND = 340;
const SOLE = GROUND - 12;

const at = (x: number, y = SOLE): Pt => ({ x, y });

/** Standing square, the chest out and the head level. */
export const stand: Pose = {
  hip: { x: 140, y: 196 },
  chest: { x: 256, y: 180 },
  neck: -50,
  reach: 74,
  head: 5,
  ear: 0,
  jaw: 0,
  lid: 0,
  tail: -168,
  curl: 14,
  paws: [at(270), at(116), at(298, SOLE - 5), at(150, SOLE - 5)],
  flat: 0,
  breath: 0,
};

/** One paw up and the weight forward: something is ahead. */
export const point: Pose = {
  ...stand,
  hip: { x: 140, y: 198 },
  chest: { x: 264, y: 184 },
  neck: -30,
  reach: 78,
  head: 2,
  ear: 8,
  tail: -178,
  curl: 3,
  paws: [at(318, 268), at(104), at(280, SOLE - 5), at(138, SOLE - 5)],
};

/** Legs apart and the head low, before and between the barks. */
export const brace: Pose = {
  ...stand,
  hip: { x: 132, y: 198 },
  chest: { x: 256, y: 202 },
  neck: -20,
  reach: 76,
  head: 0,
  ear: 10,
  tail: -170,
  curl: 5,
  paws: [at(300), at(92), at(328, SOLE - 5), at(130, SOLE - 5)],
};

export const sit: Pose = {
  ...stand,
  hip: { x: 146, y: 274 },
  chest: { x: 222, y: 190 },
  neck: -58,
  reach: 70,
  tail: -192,
  curl: -12,
  paws: [at(250), at(212), at(276, SOLE - 5), at(226, SOLE - 5)],
  flat: 1,
};

export const lie: Pose = {
  ...stand,
  hip: { x: 134, y: 286 },
  chest: { x: 250, y: 276 },
  neck: -50,
  reach: 72,
  tail: -186,
  curl: -9,
  paws: [at(340), at(196), at(356, SOLE - 5), at(208, SOLE - 5)],
  flat: 1,
};

/** Asleep, the chin on the paws. */
export const sleep: Pose = {
  ...lie,
  chest: { x: 250, y: 282 },
  neck: 12,
  reach: 72,
  head: 6,
  lid: 1,
  ear: -4,
};

/** Nose to the ground. */
export const nose: Pose = {
  ...stand,
  hip: { x: 140, y: 192 },
  chest: { x: 246, y: 204 },
  neck: 46,
  reach: 88,
  head: 42,
  ear: -14,
  tail: -164,
  curl: 14,
};

/** Front down, rear up: a stretch. */
export const bow: Pose = {
  ...stand,
  hip: { x: 138, y: 188 },
  chest: { x: 246, y: 262 },
  neck: -34,
  reach: 72,
  head: -4,
  tail: -140,
  curl: 14,
  paws: [at(334), at(130), at(352, SOLE - 5), at(162, SOLE - 5)],
};

const mix = (a: number, b: number, k: number) => a + (b - a) * k;
const mixPt = (a: Pt, b: Pt, k: number): Pt => ({ x: mix(a.x, b.x, k), y: mix(a.y, b.y, k) });

export function blend(a: Pose, b: Pose, k: number): Pose {
  return {
    hip: mixPt(a.hip, b.hip, k),
    chest: mixPt(a.chest, b.chest, k),
    neck: mix(a.neck, b.neck, k),
    reach: mix(a.reach, b.reach, k),
    head: mix(a.head, b.head, k),
    ear: mix(a.ear, b.ear, k),
    jaw: mix(a.jaw, b.jaw, k),
    lid: mix(a.lid, b.lid, k),
    tail: mix(a.tail, b.tail, k),
    curl: mix(a.curl, b.curl, k),
    paws: a.paws.map((p, i) => mixPt(p, b.paws[i]!, k)) as Pose['paws'],
    flat: mix(a.flat, b.flat, k),
    breath: mix(a.breath, b.breath, k),
  };
}

const rad = (deg: number) => (deg * Math.PI) / 180;
const n1 = (v: number) => Math.round(v * 10) / 10;

/** The outline around two circles, always drawn the same way round. */
function capsule([ax, ay, ar]: Knot, [bx, by, br]: Knot): string {
  const d = Math.hypot(bx - ax, by - ay);
  if (d <= Math.abs(ar - br) + 0.01) {
    const [x, y, r] = ar > br ? [ax, ay, ar] : [bx, by, br];
    return `M${n1(x - r)} ${n1(y)}a${n1(r)} ${n1(r)} 0 1 1 ${n1(2 * r)} 0a${n1(r)} ${n1(r)} 0 1 1 ${n1(-2 * r)} 0Z`;
  }
  const dir = Math.atan2(by - ay, bx - ax);
  const open = Math.acos((ar - br) / d);
  const on = (x: number, y: number, r: number, t: number) => `${n1(x + Math.cos(t) * r)} ${n1(y + Math.sin(t) * r)}`;
  const big = ar > br;
  return (
    `M${on(ax, ay, ar, dir + open)}A${n1(ar)} ${n1(ar)} 0 ${big ? 1 : 0} 1 ${on(ax, ay, ar, dir - open)}` +
    `L${on(bx, by, br, dir - open)}A${n1(br)} ${n1(br)} 0 ${big ? 0 : 1} 1 ${on(bx, by, br, dir + open)}Z`
  );
}

/** A limb: a smooth line through the knots with their thickness around it. */
export function tube(knots: Knot[]): string {
  const steps = 4;
  let last = knots[0]!;
  let out = '';
  for (let i = 0; i < knots.length - 1; i++) {
    const [p0, p1, p2, p3] = [knots[i - 1] ?? knots[i]!, knots[i]!, knots[i + 1]!, knots[i + 2] ?? knots[i + 1]!];
    for (let s = 1; s <= steps; s++) {
      const t = s / steps;
      const next = [0, 1, 2].map(
        (d) =>
          0.5 *
          (2 * p1[d]! +
            (p2[d]! - p0[d]!) * t +
            (2 * p0[d]! - 5 * p1[d]! + 4 * p2[d]! - p3[d]!) * t * t +
            (3 * p1[d]! - p0[d]! - 3 * p2[d]! + p3[d]!) * t * t * t),
      ) as Knot;
      out += capsule(last, next);
      last = next;
    }
  }
  return out;
}

/** Where the joint between two bones is. side says to which side it bends. */
function joint(a: Pt, b: Pt, first: number, second: number, side: 1 | -1): Pt {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const d = Math.min(Math.max(Math.hypot(dx, dy), 1), first + second - 0.5);
  const along = (first * first - second * second + d * d) / (2 * d);
  const off = Math.sqrt(Math.max(0, first * first - along * along)) * side;
  const len = Math.hypot(dx, dy) || 1;
  return { x: a.x + (dx / len) * along - (dy / len) * off, y: a.y + (dy / len) * along + (dx / len) * off };
}

export interface Shapes {
  body: string;
  neck: string;
  sheen: string;
  bib: string;
  /** The studs on the collar. */
  studs: Pt[];
  collar: string;
  tail: string;
  frontNear: string;
  frontFar: string;
  hindNear: string;
  hindFar: string;
  socks: string;
  socksFar: string;
  /** Where the head is and how it is turned. */
  head: { x: number; y: number; turn: number };
  ear: number;
  jaw: number;
  lid: number;
}

export function draw(p: Pose): Shapes {
  const { hip, chest } = p;
  const slope = Math.atan2(chest.y - hip.y, chest.x - hip.x);
  /** A point in the direction of the back, seen from o. */
  const from = (o: Pt, along: number, up: number): Pt => ({
    x: o.x + Math.cos(slope) * along + Math.sin(slope) * up,
    y: o.y + Math.sin(slope) * along - Math.cos(slope) * up,
  });
  const k = (o: Pt, r: number): Knot => [o.x, o.y, r];
  const b = p.breath * 2.2;
  const waist = mixPt(hip, chest, 0.48);
  const body = tube([
    k(from(hip, -20, 2), 32),
    k(from(hip, 6, 0), 42),
    k(from(waist, 0, 2), 41 + b * 0.6),
    k(from(chest, -4, -8), 57 + b),
    k(from(chest, 28, -8), 44 + b * 0.5),
  ]);

  const root = from(chest, 10, 20);
  const end: Pt = { x: root.x + Math.cos(rad(p.neck)) * p.reach, y: root.y + Math.sin(rad(p.neck)) * p.reach };
  const middle = mixPt(root, end, 0.5);
  const neck = tube([k(from(chest, -10, 4), 52), k(root, 48), k(middle, 41), k(end, 36)]);

  // The collar runs across the neck, close to the head.
  const across = rad(p.neck + 90);
  const c = mixPt(root, end, 0.5);
  const bend = { x: Math.cos(rad(p.neck)) * -16, y: Math.sin(rad(p.neck)) * -16 };
  const rim = (s: number) => `${n1(c.x + Math.cos(across) * s)} ${n1(c.y + Math.sin(across) * s)}`;
  const collar = `M${rim(-46)}Q${n1(c.x + bend.x)} ${n1(c.y + bend.y)} ${rim(46)}`;

  const studs = [-0.62, -0.32, 0, 0.32, 0.62].map((q) => {
    const arc = (1 - q * q) / 2;
    return { x: c.x + Math.cos(across) * 46 * q + bend.x * arc, y: c.y + Math.sin(across) * 46 * q + bend.y * arc };
  });

  // Light falls on the back from above.
  const sheen = tube([k(from(hip, -26, 37), 0.5), k(from(hip, 10, 45), 4.5), k(from(waist, 0, 45), 4), k(from(chest, -34, 48), 0.5)]);
  const bib = tube([k(from(chest, 70, 14), 9), k(from(chest, 60, -10), 17), k(from(chest, 44, -30), 12)]);

  const front = (o: Pt, paw: Pt): [string, string] => {
    const bent = joint(o, paw, 62, 64, 1);
    // Lying, the forearm rests on the ground.
    const elbow = { x: bent.x, y: Math.min(bent.y, SOLE - 3) };
    const wrist = mixPt(elbow, paw, 0.74);
    const toe = { x: paw.x + 15, y: paw.y };
    return [
      tube([k(o, 33), k(elbow, 22), k(wrist, 14.5), k(paw, 12.5), k(toe, 11.5)]),
      tube([k(mixPt(elbow, wrist, 0.5), 3), k(mixPt(elbow, wrist, 0.85), 13), k(paw, 13), k(toe, 12)]),
    ];
  };
  const hind = (o: Pt, paw: Pt): [string, string] => {
    const hock = { x: paw.x - mix(18, 46, p.flat), y: paw.y - mix(48, 5, p.flat) };
    const knee = joint(o, hock, 56, 56, -1);
    const toe = { x: paw.x + 15, y: paw.y };
    return [
      tube([k(o, 40), k(mixPt(o, knee, 0.55), 37), k(knee, 26), k(hock, 13.5), k(paw, 12.5), k(toe, 11.5)]),
      tube([k(mixPt(knee, hock, 0.72), 3), k(hock, 12), k(paw, 13), k(toe, 12)]),
    ];
  };
  const [frontNear, sockA] = front(from(chest, -2, -20), p.paws[0]);
  const [hindNear, sockB] = hind(from(hip, -4, -8), p.paws[1]);
  const [frontFar, sockC] = front(from(chest, 12, -20), p.paws[2]);
  const [hindFar, sockD] = hind(from(hip, 12, -8), p.paws[3]);

  const tail: Knot[] = [];
  let spot = from(hip, -38, 18);
  let a = p.tail;
  for (let i = 0; i < 6; i++) {
    tail.push(k(spot, 11.5 - i * 1.1));
    spot = { x: spot.x + Math.cos(rad(a)) * 17, y: Math.min(spot.y + Math.sin(rad(a)) * 17, SOLE + 2) };
    a += p.curl * (0.5 + i * 0.16);
  }

  return {
    body,
    neck,
    sheen,
    bib,
    studs,
    collar,
    tail: tube(tail),
    frontNear,
    frontFar,
    hindNear,
    hindFar,
    socks: sockA + sockB,
    socksFar: sockC + sockD,
    head: { x: end.x, y: end.y, turn: p.head },
    ear: p.ear,
    jaw: p.jaw,
    lid: p.lid,
  };
}
