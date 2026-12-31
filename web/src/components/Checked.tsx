import { Link } from 'react-router-dom';
import type { Coverage } from '../api/types';
import { seenOf } from '../lib/coverage';
import { formatNumber, plural } from '../lib/format';
import { IconCheck, IconUnknown } from './icons';

const engines = (c: Coverage) => [
  { name: 'Malware rules', tool: 'YARA', seen: c.yara, open: c.yara_open },
  { name: 'Virus scanner', tool: 'ClamAV', seen: c.clamav, open: c.clamav_open },
];

/** The engines that have seen a backup, short enough for a table. */
export function CheckedCell({ coverage: c }: { coverage: Coverage | null | undefined }) {
  if (!c) return <span className="muted">–</span>;
  return (
    <ul className="checked">
      {engines(c).map((e) => {
        const state = seenOf(e.seen, e.open);
        return (
          <li key={e.name} className={state === 'all' ? 'engine-on' : 'engine-off'}>
            {state === 'all' ? <IconCheck size={14} /> : <IconUnknown size={14} />}
            <span>
              {e.name} ({e.tool})
              {state === 'all' ? <span className="visually-hidden">: checked</span> : state === 'none' ? ': not checked' : `: ${formatNumber(e.seen)} of ${formatNumber(c.files)}`}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

/** What was looked for in a backup, and in how much of it. */
export function CheckedPanel({ coverage: c, first }: { coverage: Coverage; first: boolean }) {
  const list = engines(c);
  return (
    <section className="stack" aria-labelledby="checked-title">
      <h2 id="checked-title">What was checked</h2>
      <ul className="engines">
        <li>
          <span className="engine-on">
            <IconCheck />
          </span>
          <span>
            <strong>Encryption and unusual changes</strong>
            <span className="muted">
              {first ? `${plural(c.files, 'file')}, with no earlier backup to compare them with` : `All ${plural(c.files, 'file')}, compared with the backup before`}
            </span>
          </span>
        </li>
        {list.map((e) => {
          const state = seenOf(e.seen, e.open);
          const left = c.files - e.seen;
          return (
            <li key={e.name}>
              <span className={state === 'all' ? 'engine-on' : 'engine-off'}>{state === 'all' ? <IconCheck /> : <IconUnknown />}</span>
              <span>
                <strong>
                  {e.name} ({e.tool})
                </strong>
                <span className="muted">
                  {state === 'none'
                    ? 'Has not checked this backup'
                    : left === 0
                      ? `Checked all ${plural(c.files, 'file')}`
                      : `Checked ${formatNumber(e.seen)} of ${plural(c.files, 'file')}${state === 'all' ? '; the rest is too large or could not be read' : ''}`}
                </span>
              </span>
            </li>
          );
        })}
      </ul>
      {list.some((e) => e.open > 0) && (
        <p className="help">
          Both are switched on under <Link to="/protection">Protection</Link>. They check what is new or changed in each backup, and catch up
          once on the rest of the newest backup of every machine.
        </p>
      )}
    </section>
  );
}
