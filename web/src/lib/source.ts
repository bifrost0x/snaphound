import { api } from '../api/client';
import type { FieldSpec, Place, Source, SourceInput, SourceKind } from '../api/types';

/** Where the repository is, read from the field that says so. */
export function placeOf(kind: SourceKind, values: Record<string, string>): Place | undefined {
  const { places = [], place_field: key } = kind;
  if (!key) return undefined;
  const value = values[key] ?? '';
  if (kind.fields.find((f) => f.key === key)?.type === 'select') return places.find((p) => p.id === value) ?? places[0];
  const known = places.find((p) => p.prefix && value.startsWith(p.prefix));
  // Locations such as azure: work, but have no entry of their own.
  return known ?? (value === '' || value.startsWith('/') || value.startsWith('local:') ? places.find((p) => !p.prefix) : undefined);
}

/** The fields that matter for a place. Without a known place all of them do. */
export function fieldsAt(kind: SourceKind, place: Place | undefined): FieldSpec[] {
  const known = (kind.places ?? []).length > 0 && place !== undefined;
  return kind.fields.filter((f) => !f.places?.length || !known || f.places.includes(place.id));
}

/** Leaves out what belongs to another place, so that it is not stored by accident. */
export function valuesAt(kind: SourceKind, values: Record<string, string>): Record<string, string> {
  const keys = new Set(fieldsAt(kind, placeOf(kind, values)).map((f) => f.key));
  return Object.fromEntries(Object.entries(values).filter(([k]) => keys.has(k)));
}

const last = (path: string) =>
  path
    .replace(/[?#].*$/, '')
    .split(/[/\\:]/)
    .filter((p) => p && p !== '.')
    .pop() ?? '';

/** A name for a source nobody named. */
export function defaultName(kind: SourceKind, values: Record<string, string>): string {
  const name =
    kind.id === 'pbs'
      ? `${values.datastore ?? ''} on ${(values.server ?? '').replace(/:\d+$/, '')}`
      : values.storage === 'sftp' && values.host
        ? `${values.name || last(values.path ?? '') || kind.name} on ${values.host}`
        : values.name || last(values.repository || values.path || '') || values.bucket || values.host || kind.name;
  return name.slice(0, 80);
}

/** Whether a stored source uses something that the form tucks away. */
export function usesMore(kind: SourceKind, source: Source): boolean {
  return kind.fields.some((f) => f.more && (source.secret_set.includes(f.key) || (source.config[f.key] ?? '') !== (f.default ?? '')));
}

/** Stores a source and starts reading it, which the server would otherwise do within half a minute. */
export async function connect(input: SourceInput): Promise<void> {
  const { id } = await api.post<Source>('/sources', input);
  // A failure shows up at the source, and the server tries again by itself.
  api.post(`/sources/${id}/sync`).catch(() => undefined);
}

/** The kinds in the words of somebody who makes backups, the most common first. */
export const choices: { id: string; title: string; text: string }[] = [
  { id: 'pbs', title: 'Proxmox Backup Server', text: 'Virtual machines, containers and hosts' },
  { id: 'vzdump', title: 'Proxmox VE without a backup server', text: 'The dump directory of a storage' },
  { id: 'dir', title: 'Folders and snapshots', text: 'rsnapshot, rsync, ZFS, Btrfs, Snapper' },
  { id: 'restic', title: 'restic', text: 'Also Backrest, Autorestic and resticprofile' },
  { id: 'borg', title: 'Borg', text: 'Also Vorta and borgmatic' },
  { id: 'kopia', title: 'Kopia', text: 'Folder, S3, B2 or SFTP' },
];

export const kindTitle = (id: string) => choices.find((c) => c.id === id)?.title ?? id;
