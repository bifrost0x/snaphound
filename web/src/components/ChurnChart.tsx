import { useLayoutEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import type { Snapshot } from '../api/types';
import { formatDate, formatDayShort, formatShare } from '../lib/format';
import { verdictLabel } from '../lib/labels';

const HEIGHT = 132;
const PLOT_TOP = 18;
const PLOT_BOTTOM = 108;
const LEFT = 40;
const MIN_SLOT = 14;

function niceMax(max: number): number {
  for (const step of [0.05, 0.1, 0.25, 0.5, 1]) if (max <= step) return step;
  return Math.ceil(max);
}

/** An anomaly is a snapshot for which the scan recorded reasons. */
const isAnomalous = (s: Snapshot) => (s.stats.reasons?.length ?? 0) > 0;

export function ChurnChart({ snapshots }: { snapshots: Snapshot[] }) {
  const navigate = useNavigate();
  const [active, setActive] = useState<number | null>(null);
  const container = useRef<HTMLElement>(null);
  const [width, setWidth] = useState(720);

  // Drawn at the real pixel width, so labels keep their size on any screen.
  useLayoutEffect(() => {
    const el = container.current;
    if (!el) return;
    const measure = () => setWidth(Math.max(240, el.clientWidth));
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // The first indexed snapshot has nothing to be compared with.
  const points = snapshots
    .filter((s) => s.state === 'scanned' && s.stats.churn !== undefined && !s.stats.first)
    .slice(0, Math.min(60, Math.floor((width - LEFT) / MIN_SLOT)))
    .reverse();
  if (points.length < 2) {
    return (
      <figure ref={container}>
        <p className="muted">The chart appears once three backups have been scanned.</p>
      </figure>
    );
  }

  const max = niceMax(Math.max(...points.map((s) => s.stats.churn ?? 0)));
  const slot = (width - LEFT) / points.length;
  const barWidth = Math.min(28, slot * 0.62);
  const y = (v: number) => PLOT_BOTTOM - (v / max) * (PLOT_BOTTOM - PLOT_TOP);
  const anomalous = points.filter(isAnomalous);
  const shown = (active === null ? undefined : points[active]) ?? points[points.length - 1]!;
  const labelEvery = Math.max(1, Math.ceil(52 / slot));

  return (
    <figure ref={container} className="chart">
      <svg
        viewBox={`0 0 ${width} ${HEIGHT}`}
        role="img"
        aria-label={`Share of files changed in the last ${points.length} compared backups. ${
          anomalous.length
            ? `Unusual change in ${anomalous.map((s) => `${formatDayShort(s.taken_at)} (${formatShare(s.stats.churn)})`).join(', ')}.`
            : 'No unusual change.'
        }`}
        onMouseLeave={() => setActive(null)}
      >
        {[0, 0.5, 1].map((f) => (
          <g key={f}>
            <line className="chart-grid" x1={LEFT} x2={width} y1={y(max * f)} y2={y(max * f)} />
            <text className="chart-label" x={LEFT - 8} y={y(max * f) + 4} textAnchor="end">
              {Math.round(max * f * 1000) / 10}%
            </text>
          </g>
        ))}
        {points.map((s, i) => {
          const churn = s.stats.churn ?? 0;
          const x = LEFT + slot * i + slot / 2;
          const top = Math.min(y(churn), PLOT_BOTTOM - 1.5);
          const marked = isAnomalous(s);
          return (
            <g key={s.id} className={i === active ? 'chart-slot is-active' : 'chart-slot'}>
              <rect
                className="chart-hit"
                x={LEFT + slot * i}
                y={0}
                width={slot}
                height={PLOT_BOTTOM}
                onMouseEnter={() => setActive(i)}
                onClick={() => navigate(`/snapshots/${s.id}`)}
              />
              <rect
                className={marked ? 'chart-bar is-marked' : 'chart-bar'}
                x={x - barWidth / 2}
                y={top}
                width={barWidth}
                height={PLOT_BOTTOM - top}
                rx={Math.min(2, barWidth / 4)}
              />
              {marked && <path className="chart-mark" d={`M${x} ${top - 12}l5 8h-10z`} />}
              {(points.length - 1 - i) % labelEvery === 0 && (
                <text className="chart-label" x={Math.min(x, width - 18)} y={HEIGHT - 6} textAnchor="middle">
                  {formatDate(s.taken_at).slice(5)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <figcaption>
        <span className="num">{formatDayShort(shown.taken_at)}</span>
        <span>
          <strong className="num">{formatShare(shown.stats.churn)}</strong> changed, usual{' '}
          <span className="num">{formatShare(shown.stats.baseline_churn)}</span>
        </span>
        <span>{verdictLabel[shown.verdict]}</span>
        {anomalous.length > 0 && (
          <span className="chart-key">
            <svg width="10" height="8" viewBox="0 0 10 8" aria-hidden="true">
              <path className="chart-mark" d="M5 0l5 8H0z" />
            </svg>
            Unusual change
          </span>
        )}
      </figcaption>
    </figure>
  );
}
