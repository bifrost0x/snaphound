import type { ReactNode } from 'react';

export type Tone = 'ok' | 'bad' | 'none';

/**
 * The landscape the hound stands in. Its colour is the state of the backups
 * and fills the top of the window, so that it can be read from across a room.
 */
export function Scene({ tone, busy, children }: { tone: Tone; busy?: boolean; children: ReactNode }) {
  return (
    <div className={`scene scene-${tone}${busy ? ' is-busy' : ''}`}>
      <svg className="scene-hills" viewBox="0 0 1440 420" preserveAspectRatio="none" aria-hidden="true">
        <path className="hill-far" d="M0 210C190 90 360 80 560 170C760 260 900 60 1120 70C1260 76 1360 130 1440 180V420H0Z" />
        <path className="hill-near" d="M0 330C240 250 430 300 640 320C900 344 1080 220 1440 290V420H0Z" />
      </svg>
      {children}
    </div>
  );
}
