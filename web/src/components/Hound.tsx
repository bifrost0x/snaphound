import { useEffect, useId, useRef, useState } from 'react';
import { Life, still, type Frame, type Mood } from '../lib/life';
import { draw, stand } from '../lib/rig';
import type { Tone } from './Scene';

export type { Mood };

/** Width of the drawing, and where the front paws stand in it. */
const WIDTH = 480;
const PAWS = stand.paws[0].x;
/** It turns about the middle of its body. */
const MIDDLE = 205;

/**
 * The hound of the scenes. There is only one: on the next page it goes on from
 * where it was, and walks to its new place instead of appearing there.
 */
let walker: { life: Life; ground: number } | undefined;

/** Points to the right; the origin is where it joins the neck. */
function Head() {
  return (
    <g transform="scale(.9)">
      <path className="hound-mouth" d="M46 14L98 14L92 27C78 38 60 40 46 30Z" />
      <g data-part="teeth">
        <path className="hound-tooth" d="M86 20L97 20L92 46ZM77 24L84 24L81 37ZM69 25L76 25L72 36ZM61 25L68 25L64 35Z" />
      </g>
      <g data-part="jaw">
        <g data-part="teeth">
          <path className="hound-tooth" d="M80 33L88 33L84 16ZM71 35L78 35L74 25ZM62 36L69 36L65 27Z" />
        </g>
        <path className="hound-tongue" d="M50 37C60 31 72 32 78 37L76 44H56Z" />
        <path className="hound-tan-far" d="M40 20C58 34 80 36 95 27C96 44 80 53 62 51C46 49 36 38 40 20Z" />
      </g>
      <path
        className="hound-coat"
        d="M-38 28C-52-8-38-50 2-56C30-59 46-49 53-33C68-37 92-36 101-26C109-16 109 14 101 26C95 35 83 34 77 29C64 37 46 41 30 41C6 54-26 54-38 28Z"
      />
      <path className="hound-tan" d="M50 4C64-8 90-8 106 2C108 12 106 20 101 26C95 35 83 34 77 29C64 37 46 41 28 41C28 26 38 12 50 4Z" />
      <path className="hound-line" d="M106 6C105 18 92 22 82 20C70 19 58 22 50 32" />
      <path className="hound-nose" d="M86-32C94-42 112-38 113-25C114-14 106-9 98-11C89-14 82-23 86-32Z" />
      <path className="hound-shine" d="M92-33C97-37 105-35 107-31C102-32 97-31 92-33Z" />
      <path className="hound-iris" d="M30-22C36-30 47-29 53-21C46-14 36-14 30-22Z" />
      <circle className="hound-nose" cx="43" cy="-22.5" r="4.6" />
      <circle className="hound-tooth" cx="45" cy="-24.5" r="1.5" />
      <path className="hound-coat" d="M24-34L56-27L55-19.5C46-25 36-27 27-24Z" />
      <ellipse className="hound-tan" cx="42" cy="-38" rx="9" ry="5" transform="rotate(16 42 -38)" />
      <g data-part="lid">
        <path className="hound-coat" d="M27-31H57V-13H27Z" />
        <path className="hound-line" d="M31-20Q42-13 53-19" />
      </g>
      <g data-part="ear">
        <path className="hound-far" d="M-34-44C-24-58 4-60 15-46C17-34 10-14-1-4C-6 0-12-1-16-6C-26-16-36-32-34-44Z" />
        <path className="hound-edge" d="M-27-44C-16-53 2-53 9-44" />
      </g>
      <path className="hound-woof" data-part="woof" d="M126-22L150-32M130 6H160M126 32L148 44" />
      <g className="hound-puff" data-part="puff">
        <circle cx="122" cy="-4" r="4" />
        <circle cx="134" cy="6" r="6" />
      </g>
    </g>
  );
}

/** Puts one moment of its life into the drawing. */
function paint(svg: SVGSVGElement, f: Frame) {
  const s = draw(f.pose);
  const set = (part: string, name: string, value: string | number) =>
    svg.querySelectorAll(`[data-part="${part}"]`).forEach((el) => el.setAttribute(name, String(value)));
  // Edge-on for a moment while it turns.
  const wide = Math.abs(f.facing) < 0.2 ? 0.2 * (Math.sign(f.facing) || 1) : f.facing;
  set('all', 'transform', `translate(${(f.x + MIDDLE).toFixed(1)} 0) scale(${wide.toFixed(3)} 1) translate(${-MIDDLE} 0)`);
  for (const part of ['body', 'neck', 'sheen', 'bib', 'collar', 'tail', 'frontNear', 'frontFar', 'hindNear', 'hindFar', 'socks', 'socksFar'] as const) {
    set(part, 'd', s[part]);
  }
  svg.querySelectorAll('[data-part="stud"]').forEach((el, i) => {
    el.setAttribute('cx', s.studs[i]!.x.toFixed(1));
    el.setAttribute('cy', s.studs[i]!.y.toFixed(1));
  });
  set('shadow', 'cx', ((f.pose.hip.x + f.pose.chest.x) / 2 + 12).toFixed(1));
  set('head', 'transform', `translate(${s.head.x.toFixed(1)} ${s.head.y.toFixed(1)}) rotate(${s.head.turn.toFixed(1)})`);
  set('ear', 'transform', `rotate(${s.ear.toFixed(1)} -16 -46)`);
  set('jaw', 'transform', `rotate(${s.jaw.toFixed(1)} 44 22)`);
  set('teeth', 'opacity', s.jaw > 3 ? 1 : 0);
  set('lid', 'opacity', s.lid > 0.5 ? 1 : 0);
  set('woof', 'opacity', f.woof.toFixed(2));
  set('puff', 'opacity', (f.puff * 0.6).toFixed(2));
}

/**
 * The hound. It is alive for as long as it is in view: it breathes, looks
 * around and walks. The collar has the colour of the verdict.
 */
export function Hound({
  collar = 'none',
  mood = 'idle',
  place,
  className,
}: {
  collar?: Tone;
  mood?: Mood;
  /** Its place on the ground around it, 0 to 1. Without one it stays where it is. */
  place?: number;
  className: string;
}) {
  const id = useId();
  const svg = useRef<SVGSVGElement>(null);
  const life = useRef<Life>(null);
  const measure = useRef<() => void>(null);
  const now = useRef({ mood, place });
  now.current = { mood, place };
  // React draws the frame once; after that every moment is painted into it.
  const [frame] = useState(() => (
    <>
      <ellipse className="hound-shadow" data-part="shadow" cy="341" rx="138" ry="6" />
      <g data-part="all">
        <path className="hound-far" data-part="hindFar" />
        <path className="hound-far" data-part="frontFar" />
        <path className="hound-tan-far" data-part="socksFar" />
        <path className="hound-far" data-part="tail" />
        <path className="hound-coat" data-part="body" />
        <path className="hound-coat" data-part="neck" />
        <g clipPath={`url(#${id}trunk)`}>
          <path className="hound-tan" data-part="bib" />
          <path className="hound-light" data-part="sheen" />
        </g>
        <path className="hound-coat" data-part="hindNear" />
        <path className="hound-coat" data-part="frontNear" />
        <path className="hound-tan" data-part="socks" />
        <g clipPath={`url(#${id}trunk)`}>
          <path className="hound-collar" data-part="collar" />
          {[0, 1, 2, 3, 4].map((i) => (
            <circle key={i} className="hound-stud" data-part="stud" r="4" />
          ))}
        </g>
        <g data-part="head">
          <Head />
        </g>
      </g>
      <clipPath id={`${id}trunk`}>
        <path data-part="body" />
        <path data-part="neck" />
      </clipPath>
    </>
  ));

  useEffect(() => {
    const el = svg.current!;
    const roams = now.current.place !== undefined;
    const own = (roams && walker) || { life: new Life(now.current.mood, 0), ground: 0 };
    if (roams) walker = own;
    const being = own.life;
    life.current = being;
    being.setMood(now.current.mood);
    const calm = window.matchMedia('(prefers-reduced-motion: reduce)');
    let seen = true;
    let raf = 0;
    let last = 0;

    const step = (time: number) => {
      raf = requestAnimationFrame(step);
      // Sixty pictures a second are enough on a faster screen as well.
      if (time - last < 15) return;
      const f = being.tick(last ? (time - last) / 1000 : 0);
      last = time;
      paint(el, f);
    };
    const run = () => {
      cancelAnimationFrame(raf);
      last = 0;
      if (calm.matches) paint(el, { pose: still(being.mood), x: being.home, facing: 1, woof: 0, puff: 0 });
      else if (seen) raf = requestAnimationFrame(step);
    };
    measure.current = () => {
      const at = now.current.place;
      if (at !== undefined) {
        const ground = el.parentElement!.clientWidth;
        const unit = WIDTH / el.clientWidth;
        const max = Math.max(0, (ground - el.clientWidth) * unit);
        // The prints of the trail begin 20 pixels from its ends.
        // Only another size of the window moves it at once.
        const jump = ground !== own.ground;
        own.ground = ground;
        being.setPlace(Math.min(max, Math.max(0, (20 + (ground - 40) * at) * unit - PAWS)), 0, max, jump);
      }
      if (calm.matches) run();
    };
    measure.current();
    paint(el, being.tick(0));

    const size = new ResizeObserver(() => measure.current?.());
    size.observe(el.parentElement!);
    const view = new IntersectionObserver(([entry]) => {
      seen = entry!.isIntersecting;
      run();
    });
    view.observe(el.parentElement!);
    const follow = (e: PointerEvent) => {
      const box = el.getBoundingClientRect();
      const unit = WIDTH / box.width;
      const x = (e.clientX - box.left) * unit - being.x - 330;
      const y = (e.clientY - box.top) * unit - 90;
      being.pointer = e.pointerType === 'mouse' && Math.hypot(x, y) < 900 ? { x, y } : null;
    };
    window.addEventListener('pointermove', follow, { passive: true });
    calm.addEventListener('change', run);
    run();
    return () => {
      cancelAnimationFrame(raf);
      size.disconnect();
      view.disconnect();
      window.removeEventListener('pointermove', follow);
      calm.removeEventListener('change', run);
    };
  }, []);

  useEffect(() => {
    life.current?.setMood(mood);
    measure.current?.();
  }, [mood, place]);

  return (
    <svg ref={svg} className={`hound collar-${collar} ${className}`} data-mood={mood} viewBox={`0 30 ${WIDTH} 318`} aria-hidden="true">
      {frame}
    </svg>
  );
}

/**
 * The mood for a page that stays open: work comes first, but a finding that
 * is new since the last look is barked at for a while even then.
 */
export function useMood(working: boolean, tone: Tone, findings: number): Mood {
  const before = useRef(findings);
  const [fresh, setFresh] = useState(false);
  useEffect(() => {
    const more = findings > before.current;
    before.current = findings;
    if (more) setFresh(true);
  }, [findings]);
  useEffect(() => {
    if (!fresh) return;
    const timer = window.setTimeout(() => setFresh(false), 15_000);
    return () => window.clearTimeout(timer);
  }, [fresh]);
  if (fresh) return 'bark';
  return moodOf(working, tone);
}

export function moodOf(working: boolean, tone: Tone): Mood {
  if (working) return 'sniff';
  return tone === 'bad' ? 'bark' : tone === 'ok' ? 'calm' : 'idle';
}
