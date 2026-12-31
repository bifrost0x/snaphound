// Connects a folder on another machine the way a person does, on a phone. The
// command that shows the host keys is read from the page and run unchanged on
// that machine. See test/e2e/run.sh.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright-core';

const { SNAPHOUND_E2E_URL: url, SNAPHOUND_E2E_REMOTE: machine, SNAPHOUND_E2E_REMOTE_DIR: dir, SHOTS: shots } = process.env;
const key = readFileSync(`${dir}/id_files`, 'utf8');
const expect = (ok, text) => {
  if (ok) return;
  console.error(`sftp: ${text}`);
  process.exit(1);
};

const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/google-chrome' });
for (const width of [390, 1440]) {
  const context = await browser.newContext({ baseURL: url, viewport: { width, height: 900 }, hasTouch: width < 500, isMobile: width < 500 });
  const page = await context.newPage();
  page.setDefaultTimeout(60_000);
  await page.goto('/login');
  await page.getByLabel('User name').fill('admin');
  await page.getByLabel('Password', { exact: true }).fill('e2e admin password');
  await page.keyboard.press('Enter');
  await page.waitForURL((u) => u.pathname !== '/login');
  let n = 0;
  const look = async (what) => {
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `${what} is wider than the window`);
    if (shots) await page.screenshot({ path: `${shots}/${width}-${++n}.png`, fullPage: true });
  };
  const proceed = () => page.getByRole('button', { name: 'Continue' }).click();

  await page.goto('/sources/new?kind=dir');
  await page.getByRole('radio', { name: 'On another machine' }).check();
  const address = page.getByLabel('Address of the machine');
  await address.fill('nowhere.invalid');
  await proceed();
  await page.getByText('The machine did not answer').waitFor();
  await look('an address nobody has');

  await address.fill(machine);
  await proceed();
  const shown = await page.locator('.fingerprint').innerText();
  const printed = execFileSync('docker', ['exec', '-i', machine, 'sh'], { input: await page.locator('.codebox code').innerText() }).toString();
  expect(shown.startsWith('SHA256:') && printed.includes(shown), `the page shows ${shown}, the machine printed ${printed}`);
  await look('the fingerprint');
  await page.getByRole('button', { name: 'It is the same' }).click();

  await page.getByLabel('User', { exact: true }).fill('repo');
  await page.locator('input[type=password]').fill('wrong');
  await proceed();
  await page.getByText('did not accept the login of repo').waitFor();
  await look('a wrong password');
  await page.getByRole('radio', { name: 'SSH key' }).check();
  await page.getByLabel('SSH private key').fill(key);
  await look('the key');
  await proceed();

  await page.getByRole('button', { name: /^fixtures/ }).click();
  const row = page.locator('.folder-list li', { has: page.getByText('dir', { exact: true }) });
  await row.getByText('Connected').waitFor();
  await look('the folders');
  await row.getByRole('button', { name: /^dir/ }).click();
  await page.locator('.folders-path', { hasText: '/fixtures/dir' }).waitFor();
  await page.getByText('Enter the path').click();
  await page.getByLabel('Path', { exact: true }).fill('/fixtures/dir');
  await page.getByRole('button', { name: 'Use', exact: true }).click();
  await look('the folder that was chosen');
  await page.getByRole('button', { name: 'Check and connect' }).click();
  // The second time the same folder is there already.
  await page.getByText(width === 390 ? 'Connected. The first scan starts now.' : 'is connected already').waitFor();
  await context.close();
}
await browser.close();
console.log('sftp: a folder on another machine connects as shown');
