// Connects a Proxmox Backup Server the way a person does: the commands are
// read from the page and pasted, unchanged, into an interactive shell on the
// server. See test/e2e/run.sh.
import { execFileSync, spawnSync } from 'node:child_process';
import { chromium } from 'playwright-core';

const { SNAPHOUND_E2E_URL: url, SNAPHOUND_E2E_PBS: server, SNAPHOUND_E2E_PBS_CONTAINER: container } = process.env;
const [bareId, bareSecret] = process.env.SNAPHOUND_E2E_PBS_BARE.split(' ');

const fail = (text) => {
  console.error(`pbs: ${text}`);
  process.exit(1);
};
const expect = (ok, text) => ok || fail(text);
// The shell ends with the status of the last command, which is not zero when the commands refuse to go on.
const paste = (text) => spawnSync('docker', ['exec', '-i', container, 'bash', '-i'], { input: `${text}\n` }).stdout.toString();
// The server lists the rights in no fixed order.
const acl = () =>
  JSON.parse(execFileSync('docker', ['exec', container, 'proxmox-backup-manager', 'acl', 'list', '--output-format', 'json']).toString())
    .map((e) => `${e.ugid} ${e.path} ${e.roleid}`)
    .sort()
    .join('\n');

const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/google-chrome' });
const context = await browser.newContext({ baseURL: url, viewport: { width: 390, height: 900 }, hasTouch: true, isMobile: true });
const page = await context.newPage();
await page.goto('/login');
await page.getByLabel('User name').fill('admin');
await page.getByLabel('Password', { exact: true }).fill('e2e admin password');
await page.keyboard.press('Enter');
await page.waitForURL((u) => u.pathname !== '/login');

const proceed = () => page.getByRole('button', { name: 'Continue' }).click();
const commands = (within) => within.locator('.codebox code').innerText();
const fits = async (what) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${what} is wider than the window`);

await page.goto('/sources/new?kind=pbs');
await page.getByLabel('Address of the backup server').fill('nowhere.invalid');
await proceed();
await page.getByText('The server did not answer').waitFor();

await page.getByLabel('Address of the backup server').fill(server);
await proceed();
await page.getByRole('button', { name: 'It is the same' }).click();

// A wrong secret.
await page.getByLabel('Token ID').fill(bareId);
await page.getByLabel('Token secret').fill('00000000-0000-0000-0000-000000000000');
await proceed();
await page.getByText('The token was not accepted').waitFor();

// A token that works and may read nothing: the hint, its commands, then on without typing anything again.
await page.getByLabel('Token secret').fill(bareSecret);
await proceed();
const hint = page.locator('.notice', { hasText: 'The token works, but may not read a datastore' });
await hint.waitFor();
expect((await hint.locator('.codebox').count()) === 0, 'commands are offered before the datastore has a name');
await hint.getByLabel('Name of the datastore').fill('second');
await fits('the hint with its commands');
paste(await commands(hint));
await proceed();
const offered = () => page.getByLabel('Datastore', { exact: true }).locator('option').allInnerTexts();
await page.getByLabel('Datastore', { exact: true }).waitFor();
expect((await offered()).join() === 'second', `the token with rights for "second" is offered ${await offered()}`);

// A new token from the commands of the page.
await page.getByRole('button', { name: 'Use another token' }).click();
const create = page.locator('details.more');
const name = create.getByLabel('Name of the datastore');
await name.fill('no');
expect((await create.locator('.codebox').count()) === 0, 'commands are offered for a name that is not valid');
await name.fill('nope');
const before = acl();
const refused = paste(await commands(create));
expect(refused.includes('There is no datastore named nope'), `a wrong name is not reported: ${refused}`);
expect(acl() === before, 'a wrong name changed the rights');

await name.fill('second');
await fits('the commands');
const first = paste(await commands(create));
const id = /^Token ID: +(\S+)$/m.exec(first)?.[1];
const secret = /^Token secret: +(\S+)$/m.exec(first)?.[1];
expect(id === 'snaphound@pbs!read' && secret, `the first run printed no token: ${first}`);
const again = paste(await commands(create));
expect(again.includes('existed already') && !again.includes('Token secret:'), `the second run: ${again}`);

await page.getByLabel('Token ID').fill(id);
await page.getByLabel('Token secret').fill(secret);
await proceed();
await page.getByLabel('Datastore', { exact: true }).waitFor();
expect((await offered()).join() === 'second', `the new token is offered ${await offered()}`);

await browser.close();
console.log('pbs: the commands of the page work as pasted');
