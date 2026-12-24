import type { FieldSpec } from '../api/types';
import { humanize } from '../lib/format';
import { Checkbox, SelectField, TextArea, TextField } from './ui';

export function initialValues(fields: FieldSpec[], config: Record<string, string> = {}): Record<string, string> {
  return Object.fromEntries(fields.map((f) => [f.key, f.secret ? '' : (config[f.key] ?? f.default ?? '')]));
}

interface Props {
  fields: FieldSpec[];
  values: Record<string, string>;
  /** Secret fields that already hold a value on the server. */
  secretSet: string[];
  onChange: (key: string, value: string) => void;
}

/** Form fields described by the server for a source or channel kind. */
export function DynamicFields({ fields, values, secretSet, onChange }: Props) {
  return fields.map((f) => {
    const stored = f.secret && secretSet.includes(f.key);
    const value = values[f.key] ?? '';
    const common = {
      label: f.label,
      help: f.help,
      optional: !f.required,
      required: f.required && !stored,
      placeholder: stored ? '•••••• set — leave empty to keep' : f.placeholder,
      value,
    };
    switch (f.type) {
      case 'bool':
        return (
          <Checkbox
            key={f.key}
            label={f.label}
            help={f.help}
            checked={value === 'true'}
            onChange={(v) => onChange(f.key, v ? 'true' : 'false')}
          />
        );
      case 'select':
        return (
          <SelectField
            key={f.key}
            label={f.label}
            help={f.help}
            optional={!f.required}
            required={f.required}
            value={value}
            onChange={(e) => onChange(f.key, e.target.value)}
          >
            {!(f.options ?? []).includes(value) && <option value="">Choose…</option>}
            {(f.options ?? []).map((o) => (
              <option key={o} value={o}>
                {humanize(o)}
              </option>
            ))}
          </SelectField>
        );
      case 'textarea':
        return <TextArea key={f.key} {...common} mono rows={5} autoComplete="off" onChange={(e) => onChange(f.key, e.target.value)} />;
      default:
        return (
          <TextField
            key={f.key}
            {...common}
            type={f.type === 'password' || f.secret ? 'password' : 'text'}
            autoComplete={f.secret ? 'new-password' : 'off'}
            spellCheck={false}
            onChange={(e) => onChange(f.key, e.target.value)}
          />
        );
    }
  });
}
