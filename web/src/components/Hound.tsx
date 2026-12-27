import { useEffect, useId, useRef, useState } from 'react';
import type { Tone } from './Scene';

const body =
  'M112 214C108 180 134 164 172 166C214 169 250 170 276 156C300 142 310 116 322 84L404 122C402 162 398 200 382 232C366 264 336 276 300 272C258 266 216 246 184 246C142 246 116 238 112 214Z';
/** The same back with the neck stretched down to the ground. */
const lowBody =
  'M112 214C108 180 134 164 172 166C214 169 254 164 290 172C334 182 372 206 408 240L366 310C344 304 322 290 300 274C258 266 216 246 184 246C142 246 116 238 112 214Z';
const hindLeg =
  'M112 206C100 246 116 272 130 294C137 306 124 322 124 344L126 372C126 386 131 392 142 392H178C189 392 187 374 170 371C158 368 157 352 162 336C170 312 194 292 200 252C204 220 186 188 150 186Z';
const frontLeg =
  'M306 230C306 284 310 330 309 368C309 386 313 392 325 392H360C371 392 369 374 352 371C345 366 344 350 346 330C349 298 362 266 370 230Z';
const raisedLeg =
  'M306 226C314 270 338 290 376 288C388 288 390 296 386 306C380 320 370 330 372 344C374 357 394 361 402 349C410 335 418 321 424 303C432 281 418 260 396 254L372 220Z';

/** Points to the right; the origin is where it joins the neck. */
function Head() {
  return (
    <>
      <path className="hound-jaw" d="M70 30C100 36 134 32 158 20C162 30 156 40 142 44C120 50 92 50 74 46Z" />
      <path
        className="hound-fur"
        d="M-46 34C-62-8-40-58 8-64C40-67 62-52 80-34C112-28 146-22 168-12C184-4 184 18 170 28C140 44 96 48 62 48C30 62-20 66-46 34Z"
      />
      <path className="hound-cream" d="M96 47C92 26 112 6 142 2C160 0 178 4 180 12C180 20 176 25 170 28C150 39 122 45 96 47Z" />
      <path className="hound-nose" d="M150-19C166-26 188-16 188-2C188 10 176 14 168 8C160 2 152-8 150-19Z" />
      <path className="hound-line" d="M78 25C108 30 140 26 160 15M42-43Q56-50 68-40" />
      <g className="hound-eye">
        <ellipse className="hound-nose" cx="56" cy="-24" rx="7.5" ry="8.5" />
        <circle className="hound-glint" cx="58.5" cy="-27" r="2.3" />
      </g>
      <path className="hound-ear" d="M-10-54C18-58 28-34 26-4C24 36 18 78-8 84C-36 88-48 52-42 16C-38-16-34-48-10-54Z" />
      <path className="hound-line" d="M-10-36C6-20 6 30-8 62M-24-14C-20 10-22 36-22 54" />
      <path className="hound-woof" d="M204-22L232-34M210 8H244M204 36L230 50" />
      <g className="hound-puffs">
        <circle cx="200" cy="18" r="5" />
        <circle cx="216" cy="34" r="6.5" />
        <circle cx="236" cy="24" r="4" />
      </g>
    </>
  );
}

/**
 * What the hound is doing: it sniffs along the ground while Snaphound works, barks at a
 * finding, wags over clean backups, waits with a tilted head while nothing is
 * connected, and otherwise stands and breathes.
 */
export type Mood = 'sniff' | 'bark' | 'wag' | 'wait' | 'idle';

/**
 * The hound. It points, with a raised paw and a stiff tail, when there is
 * something ahead of it. The collar has the colour of the verdict.
 */
export function Hound({
  pointing,
  collar = 'none',
  mood = 'idle',
  className = 'hound-small',
}: {
  pointing?: boolean;
  collar?: Tone;
  mood?: Mood;
  className?: string;
}) {
  const id = useId();
  const low = mood === 'sniff';
  const trunk = low ? lowBody : body;
  const leg = pointing ? raisedLeg : frontLeg;
  return (
    <svg className={`hound hound-${mood} ${className}`} viewBox="0 20 540 374" aria-hidden="true">
      <clipPath id={`${id}body`}>
        <path d={trunk} />
      </clipPath>
      <clipPath id={`${id}coat`}>
        <path d={trunk} />
        <path d={hindLeg} />
        <path d={leg} />
      </clipPath>
      <g className="hound-tail">
        <path d={pointing ? 'M128 192C96 176 60 160 22 152' : 'M128 192C92 172 70 134 80 84'} />
        <path className="hound-tip" d={pointing ? 'M44 158C36 155 30 154 22 152' : 'M76 108Q76 96 80 84'} />
      </g>
      <path className="hound-shade" transform="translate(40)" d={hindLeg} />
      <path className="hound-shade" transform="translate(-34)" d={frontLeg} />
      <path className="hound-fur" d={trunk} />
      <path className="hound-fur" d={hindLeg} />
      <path className="hound-fur" d={leg} />
      <g clipPath={`url(#${id}coat)`}>
        <path className="hound-ear" d="M90 150H290C304 190 274 226 222 220C176 212 140 206 90 226Z" />
        <path
          className="hound-cream"
          d={low ? 'M300 280C326 276 346 284 372 316L330 330Z' : 'M420 112C388 150 370 184 360 214C352 240 366 252 384 246L424 240Z'}
        />
        <path className="hound-cream" d={pointing ? 'M100 352H200V394H100ZM350 320H430V370H350Z' : 'M100 352H380V394H100Z'} />
      </g>
      <g clipPath={`url(#${id}body)`}>
        <path className={`hound-collar collar-${collar}`} d={low ? 'M376 204Q372 262 330 300' : 'M292 118Q344 174 412 158'} />
      </g>
      <g
        transform={
          low
            ? 'translate(386 262) rotate(38) scale(.86)'
            : pointing
              ? 'translate(362 88) rotate(-6) scale(.86)'
              : 'translate(360 92) scale(.86)'
        }
      >
        <g className="hound-head">
          <Head />
        </g>
      </g>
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
  if (working) return 'sniff';
  return tone === 'bad' ? 'bark' : tone === 'ok' ? 'wag' : 'idle';
}
