import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Overview, RuleItem, Snapshot, Workload } from '../src/api/types.ts';
import { guards } from '../src/lib/guards.ts';
import { headline } from '../src/lib/headline.ts';
import { carriedFrom, looksOf, trailOf } from '../src/lib/hound.ts';
import { tokenCommands } from '../src/lib/pbs.ts';

const machine = (w: Partial<Workload> = {}) => ({ latest_id: 1, overdue: false, drill: null, ...w }) as Workload;

function overview(workloads: Workload[], verdicts: object, rest: object = {}) {
  return {
    summary: { sources: 1, workloads: workloads.length, verdicts, source_errors: 0 },
    workloads,
    engines: { yara_available: true, yara_rules: 5, clamav_available: true, clamav_address: 'clamav:3310' },
    alerts: { channels: 1, failing: 0 },
    heartbeat: { on: true, trouble: '', error: '' },
    ...rest,
  } as unknown as Overview;
}

test('the headline calls nothing clean that was not checked', () => {
  const [a, b, c] = [machine(), machine(), machine()];
  const unscanned = machine({ latest_id: null });
  assert.equal(headline(overview([a], { clean: 1 })), 'Your backups are clean');
  assert.equal(headline(overview([a, b], { clean: 2 })), 'Both machines are clean');
  assert.equal(headline(overview([a, b, c], { clean: 3 })), 'All 3 machines are clean');
  assert.equal(headline(overview([a, b, c], { clean: 1, infected: 1, suspicious: 1 })), '2 of 3 machines need attention');
  assert.equal(headline(overview([unscanned], { unknown: 1 })), 'Waiting for the first scan results');
  assert.equal(headline(overview([a, unscanned], { clean: 1, unknown: 1 })), '1 of 2 machines are clean, 1 not scanned yet');
  assert.equal(headline(overview([a, b], { clean: 1, unknown: 1 })), '1 of 2 machines are clean, 1 incomplete');
  assert.equal(headline(overview([a, machine({ overdue: true })], { clean: 2 })), '2 of 2 machines are clean, 1 without a new backup');
  assert.equal(headline(overview([], {}, { summary: { sources: 0, workloads: 0, verdicts: {} } })), 'No backups connected yet');
});

test('a guard is on only while it works', () => {
  const states = (o: Overview, rules: RuleItem[] = []) => Object.fromEntries(guards(o, rules).map((g) => [g.name, g.state]));
  const good = overview([machine()], { clean: 1 });
  assert.deepEqual(new Set(Object.values(states(good))), new Set(['on']));

  const bad = overview(
    [machine({ overdue: true, drill: { error: '', result: { cases: [{}], smallest: null } } as never })],
    { clean: 1 },
    {
      engines: { yara_available: true, yara_rules: 5, clamav_available: false, clamav_address: 'clamav:3310' },
      alerts: { channels: 2, failing: 1 },
      heartbeat: { on: true, trouble: 'Scans stand still.', error: '' },
    },
  );
  const outdated = [{ feed: 'yara', enabled: true, feed_error: 'no answer' }] as unknown as RuleItem[];
  assert.deepEqual(new Set(Object.values(states(bad, outdated))), new Set(['warn']));

  const none = overview(
    [machine()],
    { clean: 1 },
    {
      engines: { yara_available: true, yara_rules: 0, clamav_available: false, clamav_address: '' },
      alerts: { channels: 0, failing: 0 },
      heartbeat: { on: false, trouble: '', error: '' },
    },
  );
  assert.deepEqual(Object.values(states(none)), ['on', 'off', 'off', 'on', 'off', 'off']);
});

test('the trail always shows the backup to go back to', () => {
  const night = (id: number, day: number, verdict: string) => ({ id, taken_at: `2026-12-${day}T12:00:00Z`, state: 'scanned', verdict });
  const w = machine({ last_clean_id: 1, last_clean_at: '2026-12-10T12:00:00Z' });
  const trail = trailOf(w, [night(2, 20, 'suspicious'), night(3, 21, 'unknown')] as never);
  assert.deepEqual(
    trail.map((s) => [s.id, s.look]),
    [
      [1, 'best'],
      [2, 'suspicious'],
      [3, 'unread'],
    ],
  );
  assert.deepEqual(looksOf(['clean', 'clean', 'infected']), ['clean', 'best', 'infected']);
});

test('a backup without an alarm of its own names the one it comes from', () => {
  const sn = (id: number, verdict: string, score: number) => ({ id, verdict, score }) as Snapshot;
  // Newest first. The clean one had a busy day, which is no alarm.
  const list = [sn(5, 'suspicious', 0), sn(4, 'suspicious', 20), sn(3, 'suspicious', 90), sn(2, 'clean', 60), sn(1, 'infected', 0)];
  assert.deepEqual(
    list.map((_, i) => carriedFrom(list, i)?.id),
    [3, 3, undefined, undefined, undefined],
  );
  assert.equal(carriedFrom(list.slice(0, 2), 0), null);
  // Malware in the encrypted backup hides neither its alarm nor its date.
  assert.equal(carriedFrom([sn(9, 'suspicious', 0), sn(8, 'infected', 90), sn(3, 'suspicious', 90)], 0)?.id, 8);
});

test('commands for a backup server are offered only for names that cannot break them', () => {
  for (const name of ['', 'ab', 'DATASTORE name', "x'; reboot", 'a$(id)', '-rf', 'a'.repeat(33), 'tank\nreboot']) {
    assert.equal(tokenCommands(name), '', name);
  }
  for (const id of ['snaphound@pbs', "a@pbs!b'c", 'a@pbs!b c', 'a b@pbs!c', '$(id)@pbs!x']) {
    assert.equal(tokenCommands('main', id), '', id);
  }
  const made = tokenCommands('tank_1.old-2');
  assert.match(made, /^bash <<'SNAPHOUND'\n/);
  assert.match(made, /\nSNAPHOUND$/);
  assert.ok(made.includes("store='tank_1.old-2'") && made.includes('generate-token'));
  // An interactive bash reads "!" outside single quotes as a reference to its history.
  assert.equal(made.replace(/'[^']*'/g, '').includes('!'), false);
  const granted = tokenCommands('main', 'backup@pam!nightly');
  assert.ok(granted.includes("token='backup@pam!nightly'") && !granted.includes('generate-token') && !granted.includes('user create'));
});
