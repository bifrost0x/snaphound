import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { CheckJob, Control, Overview, RuleItem, Snapshot, Waiting, Workload } from '../src/api/types.ts';
import { copiesOf } from '../src/lib/copies.ts';
import { seenOf } from '../src/lib/coverage.ts';
import { firstSteps, nextStep } from '../src/lib/firstSteps.ts';
import { guards } from '../src/lib/guards.ts';
import { headline } from '../src/lib/headline.ts';
import { Life } from '../src/lib/life.ts';
import { draw } from '../src/lib/rig.ts';
import { carriedFrom, foldClean, looksOf, trailOf } from '../src/lib/hound.ts';
import { machinesOf } from '../src/lib/machines.ts';
import { tokenCommands } from '../src/lib/pbs.ts';
import { controlText, outcomeOf, waitText, windowText } from '../src/lib/scans.ts';
import { workOf } from '../src/lib/work.ts';

let next = 1;
const machine = (w: Partial<Workload> = {}) =>
  ({ id: next++, latest_id: 1, verdict: 'clean', open_findings: 0, recent: [], twin_id: null, overdue: false, drill: null, ...w }) as Workload;

function overview(workloads: Workload[], verdicts: object, rest: object = {}) {
  return {
    summary: { sources: 1, workloads: workloads.length, verdicts, source_errors: 0 },
    workloads,
    engines: { yara_available: true, yara_rules: 5, clamav_available: true, clamav_address: 'clamav:3310' },
    alerts: { channels: 1, failing: 0, arrived: 1 },
    heartbeat: { on: true, trouble: '', error: '' },
    guide: { skipped: [], practice: { ok: true, at: new Date().toISOString() }, expected: 1, missing: [], link: '', link_fixed: false },
    ...rest,
  } as unknown as Overview;
}

test('the headline calls nothing clean that was not checked', () => {
  const [a, b, c] = [machine(), machine(), machine()];
  const unscanned = machine({ latest_id: null });
  assert.equal(headline(overview([a], { clean: 1 })), 'Your backups are clean');
  assert.equal(headline(overview([a, b], { clean: 2 })), 'Both machines are clean');
  assert.equal(headline(overview([a, b, c], { clean: 3 })), 'All 3 machines are clean');
  const infected = machine({ verdict: 'infected', open_findings: 2 });
  const suspicious = machine({ verdict: 'suspicious', open_findings: 1 });
  assert.equal(headline(overview([a, infected, suspicious], {})), '2 of 3 machines need attention');
  assert.equal(headline(overview([unscanned], {})), 'Waiting for the first scan results');
  assert.equal(headline(overview([a, unscanned], {})), '1 of 2 machines are clean, 1 not scanned yet');
  assert.equal(headline(overview([a, machine({ verdict: 'unknown' })], {})), '1 of 2 machines are clean, 1 incomplete');
  assert.equal(headline(overview([a, machine({ overdue: true })], {})), '2 of 2 machines are clean, 1 without a new backup');
  assert.equal(headline(overview([machine({ overdue: true })], {})), 'Your backups are clean, but a new one is missing');
  assert.equal(headline(overview([machine({ verdict: 'infected' })], {})), 'You have seen the findings of your machine');
  assert.equal(headline(overview([], {}, { summary: { sources: 0, workloads: 0, verdicts: {} } })), 'No backups connected yet');
});

test('findings marked as seen end the alarm, a report from outside does not', () => {
  const seen = machine({ verdict: 'infected' });
  const told = machine({ verdict: 'suspicious', told: true });
  assert.equal(headline(overview([machine(), seen], {})), '1 of 2 machines are clean, 1 with findings you have seen');
  assert.equal(headline(overview([machine(), told], {})), '1 of 2 machines needs attention');
});

test('the files and the disks of a virtual machine are one machine with the worse result', () => {
  const disks = machine({ kind: 'image', name: 'vm/100', recent: ['clean', 'clean', 'suspicious'], verdict: 'suspicious', open_findings: 1, pending: 2, scanning: 1 });
  const files = machine({ kind: 'files', name: 'vm/100 (files)', pending: 1, scanning: 1, recent: ['clean', 'clean'], twin_id: disks.id });
  disks.twin_id = files.id;
  const [one, ...more] = machinesOf([disks, files, machine()]);
  assert.equal(more.length, 1);
  assert.deepEqual(
    [one!.id, one!.name, one!.verdict, one!.open_findings, one!.pending, one!.scanning, one!.recent],
    [files.id, 'vm/100', 'suspicious', 1, 3, 2, ['clean', 'suspicious']],
  );
  assert.equal(headline(overview([disks, files], {})), 'Your machine needs attention');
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
      alerts: { channels: 2, failing: 1, arrived: 1 },
      guide: { skipped: [], practice: { ok: false, at: new Date().toISOString() }, expected: 0, missing: [] },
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
      alerts: { channels: 0, failing: 0, arrived: 0 },
      guide: { skipped: [], practice: null, expected: 0, missing: [] },
      heartbeat: { on: false, trouble: '', error: '' },
    },
  );
  assert.deepEqual(Object.values(states(none)), ['on', 'off', 'off', 'off', 'on', 'off', 'off']);

  const unheard = overview([machine()], { clean: 1 }, { alerts: { channels: 1, failing: 0, arrived: 0 } });
  assert.equal(states(unheard)['Messages to you'], 'warn');
  const uncovered = overview([machine()], { clean: 1 }, { guide: { ...good.guide, expected: 2, missing: ['nas'] } });
  assert.equal(states(uncovered)['Missing backups'], 'warn');
});

test('the setup leads to the first step that is open and can be done', () => {
  const next = (o: Overview, now?: number) => nextStep(firstSteps(o, now))?.key;
  const bare = { engines: { yara_rules: 0, clamav_address: '' }, alerts: { channels: 0, failing: 0, arrived: 0 }, heartbeat: { on: false } };
  const guide = (skipped: string[], rest: object = {}) => ({ ...bare, guide: { skipped, practice: null, expected: 0, missing: [], ...rest } });
  const empty = { sources: 0, workloads: 0, verdicts: {} };
  assert.equal(next(overview([], {}, { ...guide([]), summary: empty })), 'backup');
  assert.equal(next(overview([], {}, guide([]))), 'tell');
  // A channel alone is not enough: somebody has to see a message arrive.
  assert.equal(next(overview([], {}, { ...guide([]), alerts: { channels: 1, failing: 0, arrived: 0 } })), 'tell');
  assert.equal(next(overview([], {}, guide(['tell']))), 'malware');
  // Without machines and without a clean backup two steps have to wait.
  assert.equal(next(overview([], {}, guide(['tell', 'malware']))), 'self');
  assert.equal(next(overview([], {}, guide(['tell', 'malware', 'self']))), undefined);
  assert.equal(next(overview([machine()], {}, guide(['tell', 'malware']))), 'machines');
  assert.equal(next(overview([machine()], {}, guide(['tell', 'malware', 'machines', 'self']))), 'practice');
  const whole = overview([machine()], {});
  assert.equal(next(whole), undefined);
  assert.equal(next(whole, Date.now() + 200 * 86_400_000), 'practice');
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
  for (const name of ['ab', 'DATASTORE name', "x'; reboot", 'a$(id)', '-rf', 'a'.repeat(33), 'tank\nreboot']) {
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
  const asked = tokenCommands('');
  assert.ok(asked.includes('datastore list --output-format json') && asked.includes('/dev/tty') && !asked.includes("store=''"));
  assert.equal(asked.replace(/'[^']*'/g, '').includes('!'), false);
  const granted = tokenCommands('main', 'backup@pam!nightly');
  assert.ok(granted.includes("token='backup@pam!nightly'") && !granted.includes('generate-token') && !granted.includes('user create'));
});

test('a second copy is compared by what it holds, not by where it is', () => {
  const here = machine({ id: 1, source_id: 1, name: 'web01', verdict: 'suspicious', newest_at: '2026-12-26T00:00:00Z', every_sec: 86_400, last_clean_at: '2026-12-20T00:00:00Z' });
  const copy = (w: Partial<Workload>) =>
    machine({ id: 2, source_id: 2, name: 'WEB01', verdict: 'clean', newest_at: '2026-12-26T00:00:00Z', every_sec: 86_400, last_clean_at: null, ...w });
  const one = (w: Partial<Workload>, me = here) => copiesOf(me, [me, copy(w), machine({ id: 3, source_id: 2, name: 'db01' })]);

  assert.equal(one({ source_id: 1 }).length, 0, 'another machine of the same source is no copy');
  assert.equal(one({}).length, 1);
  assert.deepEqual(one({ newest_at: '2026-12-25T02:00:00Z' })[0]?.lines[0], 'As current as this one.');
  const behind = one({ newest_at: '2026-12-22T00:00:00Z', last_clean_at: '2026-12-22T00:00:00Z' })[0];
  assert.equal(behind?.ok, false);
  assert.match(behind?.lines.join(' ') ?? '', /^4 days behind: .*Clean there, suspicious here\. Its last clean backup is newer than the one here/);
  const clean = machine({ ...here, verdict: 'clean' });
  assert.equal(one({}, clean)[0]?.ok, true);
  assert.deepEqual(one({ verdict: 'infected' }, clean)[0], { workload: copy({ verdict: 'infected' }), ok: false, lines: ['As current as this one.', 'Infected there, clean here.'] });
  assert.equal(one({ latest_id: null, newest_at: null }, clean)[0]?.ok, false);
});

test('older clean backups in a row fold into one line from four on', () => {
  const list = ['suspicious', 'clean', 'clean', 'clean', 'clean', 'clean', 'infected', 'clean', 'clean'].map(
    (verdict, id) => ({ id, state: 'scanned', verdict, gone: false }) as Snapshot,
  );
  assert.deepEqual(foldClean(list), [
    { from: 0, to: 1, folded: false },
    { from: 1, to: 2, folded: false },
    { from: 2, to: 6, folded: true },
    { from: 6, to: 7, folded: false },
    { from: 7, to: 8, folded: false },
    { from: 8, to: 9, folded: false },
  ]);
  list[3]!.state = 'failed';
  assert.equal(foldClean(list).some((r) => r.folded), false, 'a failed scan breaks the row');
});

test('an engine has seen a backup once nothing is left that it could check', () => {
  assert.equal(seenOf(0, 5), 'none');
  assert.equal(seenOf(3, 2), 'part');
  assert.equal(seenOf(3, 0), 'all');
  assert.equal(seenOf(0, 0), 'all'); // an empty backup, or nothing but files too large
});

test('the hound never stands still, never jumps and walks to its new place', () => {
  const hound = new Life('calm', 100, 0, 2000, () => 0.5);
  let last = hound.tick(0.016);
  let rest = 0;
  let farthest = 0;
  const run = (seconds: number) => {
    for (let i = 0; i < seconds * 60; i++) {
      const f = hound.tick(1 / 60);
      farthest = Math.max(farthest, Math.abs(f.x - last.x), Math.abs(f.pose.chest.y - last.pose.chest.y));
      const moved = Math.abs(f.pose.breath - last.pose.breath) + Math.abs(f.pose.head - last.pose.head) + Math.abs(f.pose.tail - last.pose.tail);
      rest = moved > 0.001 ? 0 : rest + 1;
      assert.ok(rest < 6, `still at ${i / 60} s`);
      assert.ok(!draw(f.pose).body.includes('NaN'));
      last = f;
    }
  };
  run(90);
  hound.setMood('bark');
  hound.setPlace(1800, 0, 2000);
  run(8);
  assert.ok(Math.abs(last.x - 1800) < 400);
  hound.setMood('sniff');
  const seen = new Set<number>();
  for (let i = 0; i < 60; i++) {
    run(1);
    seen.add(Math.round(last.x / 400));
  }
  assert.ok(seen.size >= 5, 'it searches the whole ground');
  assert.ok(farthest < 16, `one step went ${farthest}`);
});

test('the schedule is said in words', () => {
  const now = new Date(2026, 0, 5, 12).getTime();
  const later = new Date(2026, 0, 5, 22).toISOString();
  const window = { days: [1, 2, 3, 4, 5], from: '22:00', to: '06:00', zone: Intl.DateTimeFormat().resolvedOptions().timeZone };
  const c = (over: Partial<Control>): Control => ({ window: null, paused: false, paused_until: null, open: true, next: null, parallel: 0, machines: 1, ...over });
  assert.equal(windowText(window), 'Monday to Friday, 22:00 to 06:00');
  assert.equal(windowText({ ...window, days: [0, 6], to: '22:00' }), 'Sat, Sun, all day');
  assert.equal(windowText({ ...window, zone: 'Elsewhere' }), 'Monday to Friday, 22:00 to 06:00 (Elsewhere)');
  assert.match(controlText(c({}), now), /as soon as they are found/);
  assert.match(controlText(c({ window, open: false, next: later }), now), /Next at/);
  assert.match(controlText(c({ paused: true, open: false }), now), /until somebody resumes/);

  const w = (over: Partial<Waiting>) => ({ asked: false, auto: true, retry_at: null, source_problem: '', ...over }) as Waiting;
  const shut = c({ window, open: false, next: later });
  assert.match(waitText(w({}), shut, now), /^Waits until/);
  assert.equal(waitText(w({ asked: true }), shut, now), 'Next in line');
  assert.equal(waitText(w({ auto: false }), c({}), now), 'Waits until you scan it');
  assert.equal(waitText(w({ asked: true, source_problem: 'timeout' }), c({}), now), 'Its source does not answer');
  assert.equal(waitText(w({ source_problem: 'switched off' }), c({}), now), 'Its source is switched off');
});

test('a check is only called fine if every file was looked at', () => {
  const job = (state: string, result: object) => ({ yara: true, clamav: false, state, error: '', result: { indexed: true, done: 10, ...result } }) as CheckJob;
  assert.equal(outcomeOf(job('done', {})).tone, 'ok');
  for (const gap of ['unreadable', 'changed', 'unread', 'missed']) assert.equal(outcomeOf(job('done', { [gap]: 1 })).tone, 'warn', gap);
  assert.equal(outcomeOf(job('done', { found: 1, unreadable: 1 })).tone, 'bad');
  assert.equal(outcomeOf(job('cancelled', {})).tone, 'warn');
  assert.equal(outcomeOf(job('failed', { found: 2 })).tone, 'bad');
  assert.equal(outcomeOf(job('done', { indexed: false, found: 1, serious: 0 })).tone, 'warn');
  assert.equal(outcomeOf(job('done', { indexed: false, found: 2, serious: 1 })).tone, 'bad');
  assert.match(outcomeOf({ ...job('done', { indexed: false }), yara: false }).title, /none is on a hash list$/);
  assert.match(outcomeOf(job('done', { indexed: false })).notes.join(' '), /never compared/);
});

test('backups that are held back do not count as work', () => {
  const o = (pending: number, held: number) => overview([], {}, { summary: { scanned: 4, scanning: 0, pending, held }, activity: [] });
  assert.equal(workOf(o(3, 3)), null);
  assert.deepEqual([workOf(o(3, 1))!.waiting, workOf(o(3, 1))!.total], [2, 6]);
});
