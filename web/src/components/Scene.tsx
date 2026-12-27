import { useId, type ReactNode } from 'react';

export type Tone = 'ok' | 'bad' | 'none';

/** One tile of the landscape. Everything in it repeats after this many pixels. */
const TILE = 1200;

/** A pine with three tiers of branches, standing on y. */
function pine(x: number, y: number, h: number): string {
  const w = h * 0.23;
  const at = (dx: number, up: number) => `${(x + dx * w).toFixed(1)} ${(y - up * h).toFixed(1)}`;
  return (
    `M${at(0, 1)}L${at(0.5, 0.64)}L${at(0.28, 0.64)}L${at(0.78, 0.36)}L${at(0.45, 0.36)}L${at(1, 0.08)}L${at(0.16, 0.08)}L${at(0.16, -0.1)}` +
    `L${at(-0.16, -0.1)}L${at(-0.16, 0.08)}L${at(-1, 0.08)}L${at(-0.45, 0.36)}L${at(-0.78, 0.36)}L${at(-0.28, 0.64)}L${at(-0.5, 0.64)}Z`
  );
}

/** The top of the middle hill, which the pines stand on. */
const hillTop = (x: number) => -46 - 16 * Math.sin((x / TILE) * Math.PI * 2 + 0.6) - 7 * Math.sin((x / TILE) * Math.PI * 6);

const forest = [22, 58, 86, 130, 262, 296, 318, 470, 604, 640, 668, 700, 742, 890, 1010, 1046, 1080]
  .map((x, i) => pine(x, hillTop(x) + 4, [52, 74, 46, 60, 44, 66, 38, 50, 58, 82, 48, 70, 42, 54, 64, 80, 50][i]!))
  .join('');

const hill = `M0 40${Array.from({ length: 41 }, (_, i) => `L${i * 30} ${hillTop(i * 30).toFixed(1)}`).join('')}L${TILE} 40Z`;

const grass = Array.from({ length: 30 }, (_, i) => {
  const x = 14 + i * 40 + ((i * 37) % 23);
  const h = 6 + ((i * 29) % 7);
  return `M${x} -14l-4 -${h}l6 ${h - 3}l3 -${h + 2}l2 ${h + 1}l6 -${h - 2}l-3 ${h}Z`;
}).join('');

/** Hills, pines and grass along the bottom of what they are in. */
export function Land() {
  const id = useId();
  const layer = (name: string, d: string) => (
    <pattern id={id + name} width={TILE} height="400" y="-360" patternUnits="userSpaceOnUse">
      <path className={`land-${name}`} transform="translate(0 360)" d={d} />
    </pattern>
  );
  return (
    <svg className="land" aria-hidden="true">
      <defs>
        {layer('ridge', 'M0 40V-70L90-104L150-84L250-132L330-96L400-112L520-66L640-100L730-78L850-126L930-92L1010-110L1120-64L1200-70V40Z')}
        {layer('mist', 'M120-108a13 13 0 0 1 25-6a19 19 0 0 1 36 2a12 12 0 0 1 21 8a7 7 0 0 1-2 13H128a9 9 0 0 1-8-17ZM760-122a10 10 0 0 1 19-5a16 16 0 0 1 30 2a10 10 0 0 1 17 6a6 6 0 0 1-2 11H766a7 7 0 0 1-6-14Z')}
        {layer('forest', hill + forest)}
        {layer('ground', `M0 40V-16Q300-28 600-17T1200-16V40Z${grass}`)}
      </defs>
      {/* The bottom edge is zero, whatever the height is. */}
      <svg y="100%" overflow="visible">
        {['ridge', 'mist', 'forest', 'ground'].map((name) => (
          <rect key={name} className={`layer-${name}`} x={-TILE} y="-350" width="600%" height="350" fill={`url(#${id}${name})`} />
        ))}
      </svg>
    </svg>
  );
}

/**
 * The landscape the hound stands in. Its colour is the state of the backups
 * and fills the top of the window, so that it can be read from across a room.
 */
export function Scene({ tone, children }: { tone: Tone; children: ReactNode }) {
  return (
    <div className={`scene scene-${tone}`}>
      <Land />
      {children}
    </div>
  );
}
