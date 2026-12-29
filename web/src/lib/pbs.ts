/** A datastore name as Proxmox Backup Server accepts it. */
export const storeName = /^[A-Za-z0-9_][A-Za-z0-9._-]{2,31}$/;

/** user@realm!name, limited to what can stand inside single quotes in a shell. */
export const tokenId = /^[A-Za-z0-9_][A-Za-z0-9._-]*@[A-Za-z0-9_][A-Za-z0-9._-]*![A-Za-z0-9_][A-Za-z0-9._-]*$/;

/**
 * Commands for the shell of a Proxmox Backup Server that give read access to
 * one datastore and to the list of tasks. Without a store they take the only one there is, or ask on the
 * terminal which one it shall be. Without a token ID they also create the user snaphound@pbs
 * and its token "read"; with one they only set the rights for that token.
 *
 * They are pasted as they are, so everything a paste can break is avoided:
 * one here-document instead of separate lines, which also keeps a failure
 * from closing the session, and no "!" outside single quotes, which an
 * interactive bash would take for a reference to its history. Running them
 * again is safe. Returns '' while a name is not valid.
 */
export function tokenCommands(store: string, existing?: string): string {
  if ((store !== '' && !storeName.test(store)) || (existing !== undefined && !tokenId.test(existing))) return '';
  const [user, name] = (existing ?? 'snaphound@pbs!read').split('!') as [string, string];
  const find = [
    `set -- $(proxmox-backup-manager datastore list --output-format json | grep -o '"name":"[^"]*"' | cut -d '"' -f 4)`,
    'case $# in',
    '0) echo "There is no datastore on this server. Nothing was changed."; exit 1 ;;',
    '1) store=$1 ;;',
    '*)',
    '  echo "Datastores: $*"',
    `  printf 'Which one shall Snaphound read? '`,
    // The commands come in over standard input, the answer from the terminal.
    '  { read -r store < /dev/tty; } 2>/dev/null || { echo; echo "No answer. Nothing was changed."; exit 1; }',
    '  ;;',
    'esac',
  ];
  const create = [
    `if proxmox-backup-manager user list --output-format json | grep -q '"userid":"${user}"'; then`,
    '  echo "The user $user exists already."',
    'else',
    '  proxmox-backup-manager user create "$user"',
    'fi',
    `if proxmox-backup-manager user list-tokens "$user" --output-format json | grep -q '"token-name":"${name}"'; then`,
    '  secret=',
    'else',
    `  secret=$(proxmox-backup-manager user generate-token "$user" ${name} | sed -n 's/.*"value": *"\\([^"]*\\)".*/\\1/p')`,
    '  [ -n "$secret" ] || { echo "The token could not be created."; exit 1; }',
    'fi',
  ];
  const result = [
    'echo',
    'echo "Token ID:     $token"',
    'if [ -n "$secret" ]; then',
    '  echo "Token secret: $secret"',
    '  echo "The secret is shown only this once."',
    'else',
    '  echo "The token existed already. Its secret cannot be shown again; use the one you saved."',
    `  echo "If it is lost, delete the token and run this again: proxmox-backup-manager user delete-token $user ${name}"`,
    'fi',
  ];
  return [
    "bash <<'SNAPHOUND'",
    'set -eu',
    ...(store === '' ? find : [`store='${store}'`]),
    `user='${user}'`,
    `token='${user}!${name}'`,
    'proxmox-backup-manager datastore show "$store" >/dev/null 2>&1 || {',
    '  echo "There is no datastore named $store. Nothing was changed. These exist:"',
    '  proxmox-backup-manager datastore list',
    '  exit 1',
    '}',
    ...(existing === undefined ? create : []),
    'for id in "$user" "$token"; do',
    '  proxmox-backup-manager acl update "/datastore/$store" DatastoreReader --auth-id "$id"',
    // Read-only as well: lets Snaphound report tasks of the server that failed.
    '  proxmox-backup-manager acl update /system/tasks Audit --auth-id "$id"',
    'done',
    ...(existing === undefined ? result : ['echo "$token may now read the datastore $store."']),
    'SNAPHOUND',
  ].join('\n');
}
