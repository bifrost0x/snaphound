import type { EngineStatus as Engines } from '../api/types';
import { Link } from 'react-router-dom';
import { plural } from '../lib/format';
import { IconCheck, IconUnknown } from './icons';
import { ButtonLink, Notice } from './ui';

function Line({ on, name, children }: { on: boolean; name: string; children: string }) {
  return (
    <li>
      <span className={on ? 'engine-on' : 'engine-off'}>{on ? <IconCheck /> : <IconUnknown />}</span>
      <span>
        <strong>{name}</strong>
        <span className="muted">{children}</span>
      </span>
    </li>
  );
}

export function EngineList({ engines }: { engines: Engines }) {
  const clam = engines.clamav_available
    ? engines.clamav_version || 'Connected'
    : engines.clamav_address
      ? `Configured at ${engines.clamav_address}, not answering`
      : 'Not configured';
  return (
    <>
      <ul className="engines">
        <Line on name="Encryption anomalies">
          Built in
        </Line>
        <Line on name="Hash lists">
          Built in
        </Line>
        <Line on={engines.yara_available} name="YARA">
          {engines.yara_available
            ? `${engines.yara_version || 'Installed'}, ${plural(engines.yara_rules, 'active rule file')}`
            : 'Not installed'}
        </Line>
        <Line on={engines.clamav_available} name="ClamAV">
          {clam}
        </Line>
      </ul>
      {!engines.yara_available && !engines.clamav_available && (
        <p className="help">
          No signature engine is available. Encryption anomalies and hash lists still work; install YARA-X or connect ClamAV to match file
          contents as well.
        </p>
      )}
    </>
  );
}

/** Tells what a verdict does not cover while signatures are missing or an engine is down. */
export function EngineNotice({ engines }: { engines: Engines }) {
  if (engines.problem) {
    return (
      <Notice
        tone="warning"
        title="Scans are waiting"
        action={
          <ButtonLink small to="/protection">
            Show
          </ButtonLink>
        }
      >
        {engines.problem}
      </Notice>
    );
  }
  if (!engines.clamav_available && engines.yara_rules === 0) {
    return (
      <Notice tone="info">
        No malware signatures are active. Backups are checked for encryption and hash lists only. <Link to="/protection">Turn them on</Link>{' '}
        to look for known malware.
      </Notice>
    );
  }
  return null;
}
