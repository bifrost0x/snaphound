import { Link } from 'react-router-dom';
import type { Overview } from '../api/types';
import { formatNumber, plural } from '../lib/format';
import { controlText } from '../lib/scans';
import { workOf } from '../lib/work';
import { DateTime } from './ui';
import { visible } from './text';

/** Says on Home that backups are being read, how far that is and what is read right now. */
export function Working({ overview }: { overview: Overview }) {
  const work = workOf(overview);
  const { held } = overview.summary;
  const wait = held > 0 && (
    <>
      {plural(held, 'backup')} {held === 1 ? 'waits' : 'wait'}
      {overview.control.open
        ? ' until you scan them, as their machine is not scanned by itself'
        : overview.control.paused
          ? ' for the end of the pause'
          : `. ${controlText(overview.control)}`}
      .{' '}
      <Link to="/scans">Show scans</Link>
    </>
  );
  if (!work) return wait ? <p className="held muted">{wait}</p> : null;
  const first = work.done === 0 || overview.workloads.some((w) => w.latest_id === null);
  return (
    <section className="working" aria-labelledby="working-title">
      <div className="working-head">
        <h2 id="working-title">
          <span className="working-pulse" aria-hidden="true" />
          {first ? 'Reading your backups for the first time' : 'Reading new backups'}
        </h2>
        <p role="status">
          {formatNumber(work.done)} of {plural(work.total, 'backup')} read
        </p>
      </div>
      <progress max={work.total} value={work.done} aria-labelledby="working-title" />
      <p className="muted">
        {work.now.length > 0 ? (
          <>
            Now:{' '}
            {work.now.map((a, i) => (
              <span key={a.snapshot_id}>
                {i > 0 && ', '}
                <Link to={`/snapshots/${a.snapshot_id}`}>
                  <span className="name">{visible(a.workload_name)}</span> <DateTime value={a.taken_at} />
                </Link>
              </span>
            ))}
            .{' '}
          </>
        ) : overview.engines.problem ? (
          'Reading goes on once the notice above is dealt with. '
        ) : (
          'The next one starts in a moment. '
        )}
        {work.waiting > 0 && `${formatNumber(work.waiting)} more ${work.waiting === 1 ? 'is' : 'are'} waiting. `}
        {first && 'The first reading takes the longest, hours for large backups. It goes on when you close this page.'}
      </p>
      {wait && <p className="muted">{wait}</p>}
    </section>
  );
}
