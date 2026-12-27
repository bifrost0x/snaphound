import { useState, type FormEvent, type ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { api, errorText } from '../api/client';
import type { Source, SourceInput, SourceKind, TestResult } from '../api/types';
import { formatInterval, humanize } from '../lib/format';
import { connect, defaultName, fieldsAt, placeOf, usesMore, valuesAt } from '../lib/source';
import { useSetupPath } from '../lib/setupPath';
import { useFeedback } from './Dialog';
import { DynamicFields, initialValues } from './DynamicFields';
import { Button, ButtonLink, Checkbox, Notice, SelectField, TextField } from './ui';

const intervals = [900, 1800, 3600, 7200, 21600, 43200, 86400];

interface Draft {
  name: string;
  values: Record<string, string>;
  interval: number;
  backfill: string;
  enabled: boolean;
}

/** Checks that the backup can be opened, then stores it. */
export function useSourceDraft(kind: SourceKind, source?: Source, preset: Record<string, string> = {}) {
  const navigate = useNavigate();
  const path = useSetupPath();
  const { toast } = useFeedback();
  const [draft, setDraft] = useState<Draft>(() => ({
    name: source?.name ?? '',
    values: { ...initialValues(kind.fields, source?.config), ...preset },
    interval: source?.interval_sec ?? 3600,
    backfill: String(source?.backfill ?? 30),
    enabled: source?.enabled ?? true,
  }));
  const [problem, setProblem] = useState<{ text: string; from: 'test' | 'save' } | null>(null);
  const [busy, setBusy] = useState(false);

  const change = (part: Partial<Draft>) => {
    setDraft((d) => ({ ...d, ...part }));
    setProblem(null);
  };
  const setValue = (key: string, value: string) => {
    setDraft((d) => ({ ...d, values: { ...d.values, [key]: value } }));
    setProblem(null);
  };

  const save = async (skipTest = false) => {
    const values = source ? draft.values : valuesAt(kind, draft.values);
    const input: SourceInput = {
      name: draft.name.trim() || defaultName(kind, values),
      kind: kind.id,
      values,
      interval_sec: draft.interval,
      backfill: Number(draft.backfill),
      enabled: draft.enabled,
    };
    setBusy(true);
    setProblem(null);
    let from: 'test' | 'save' = 'test';
    try {
      if (!skipTest) {
        const test = await api.post<TestResult>('/sources/test', source ? { ...input, id: source.id } : input);
        if (!test.ok) {
          setProblem({ text: test.error || 'The test failed without a message.', from });
          setBusy(false);
          return;
        }
      }
      from = 'save';
      if (source) await api.put(`/sources/${source.id}`, input);
      else await connect(input);
      toast(source ? 'Saved' : 'Connected. The first scan starts now.');
      navigate(source ? '/sources' : path.done);
    } catch (err) {
      setProblem({ text: errorText(err), from });
      setBusy(false);
    }
  };
  return { draft, change, setValue, save, busy, problem };
}

export type SourceDraft = ReturnType<typeof useSourceDraft>;

/** What went wrong, and the way past a test that cannot succeed right now. */
export function SaveProblem({ state }: { state: SourceDraft }) {
  if (!state.problem) return null;
  const test = state.problem.from === 'test';
  return (
    <Notice
      tone="error"
      title={test ? 'The backup could not be opened' : 'Not saved'}
      action={
        test && (
          <Button small disabled={state.busy} onClick={() => void state.save(true)}>
            Save without the check
          </Button>
        )
      }
    >
      <span className="verbatim">{state.problem.text}</span>
    </Notice>
  );
}

export function MoreOptions({ kind, state, source }: { kind: SourceKind; state: SourceDraft; source?: Source }) {
  const { draft, change, setValue } = state;
  const more = fieldsAt(kind, placeOf(kind, draft.values)).filter((f) => f.more);
  const options = intervals.includes(draft.interval) ? intervals : [...intervals, draft.interval].sort((a, b) => a - b);
  const [open] = useState(() => source !== undefined && usesMore(kind, source));
  return (
    <details className="more" open={open}>
      <summary>
        More options{' '}
        <span>
          name, schedule
          {more.length > 0 && `, ${more.map((f) => f.label.toLowerCase()).join(', ')}`}
        </span>
      </summary>
      <div className="form-fields">
        <TextField
          label="Name"
          optional
          maxLength={80}
          placeholder={defaultName(kind, draft.values)}
          value={draft.name}
          onChange={(e) => change({ name: e.target.value })}
        />
        <DynamicFields fields={more} values={draft.values} secretSet={source?.secret_set ?? []} onChange={setValue} />
        <div className="field-row">
          <SelectField label="Look for new backups" value={draft.interval} onChange={(e) => change({ interval: Number(e.target.value) })}>
            {options.map((sec) => (
              <option key={sec} value={sec}>
                {humanize(formatInterval(sec))}
              </option>
            ))}
          </SelectField>
          <TextField
            label="Older backups to check"
            type="number"
            min={1}
            max={10000}
            required
            help="Per machine, when it is first connected."
            value={draft.backfill}
            onChange={(e) => change({ backfill: e.target.value })}
          />
        </div>
        <Checkbox
          label="Check this backup regularly"
          help="Switch it off to keep the results without reading new backups."
          checked={draft.enabled}
          onChange={(enabled) => change({ enabled })}
        />
      </div>
    </details>
  );
}

/** Asks only for what the chosen kind and place need. */
export function SourceForm({
  kind,
  source,
  preset,
  children,
}: {
  kind: SourceKind;
  source?: Source;
  preset?: Record<string, string>;
  children?: ReactNode;
}) {
  const state = useSourceDraft(kind, source, preset);
  const { draft, setValue, save, busy } = state;
  const place = placeOf(kind, draft.values);
  const key = kind.place_field;
  const isSelect = kind.fields.find((f) => f.key === key)?.type === 'select';
  const fields = fieldsAt(kind, place)
    .filter((f) => !f.more && !(isSelect && f.key === key))
    .map((f) => (f.key === key && place?.placeholder ? { ...f, label: 'Location', placeholder: place.placeholder, help: undefined } : f));

  return (
    <form
      className="form"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        void save();
      }}
    >
      {children}
      {!kind.available && (
        <Notice tone="warning" title={`${kind.name} is missing on this server`}>
          Install the program where Snaphound runs, or use the container image, which includes it.
        </Notice>
      )}
      {/* An address says where it is, a list of storages needs the choice again. */}
      {key && (!source || isSelect) && (
        <fieldset className="fieldset">
          <legend>Where is it?</legend>
          <div className="segmented">
            {(kind.places ?? []).map((p) => (
              <label key={p.id}>
                <input
                  type="radio"
                  name="place"
                  checked={p.id === place?.id}
                  onChange={() => setValue(key, isSelect ? p.id : (p.prefix ?? ''))}
                />
                <span>{p.label}</span>
              </label>
            ))}
          </div>
        </fieldset>
      )}
      <div className="form-fields">
        <DynamicFields fields={fields} values={draft.values} secretSet={source?.secret_set ?? []} onChange={setValue} />
      </div>
      <MoreOptions kind={kind} state={state} source={source} />
      <SaveProblem state={state} />
      <div className="button-row">
        <Button type="submit" variant="primary" busy={busy} disabled={busy || (!source && !kind.available)}>
          {busy ? 'Opening the backup' : source ? 'Save changes' : 'Connect'}
        </Button>
        <ButtonLink to="/sources" variant="ghost">
          Cancel
        </ButtonLink>
      </div>
    </form>
  );
}
