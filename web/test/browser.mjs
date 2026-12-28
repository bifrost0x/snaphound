// Opens every page of a filled instance in a small and a large window, light
// and dark. See test/e2e/run.sh.
import { chromium } from 'playwright-core';

const url = process.env.SNAPHOUND_E2E_URL;
const problems = new Set();
const browser = await chromium.launch({ executablePath: process.env.CHROME || '/usr/bin/google-chrome' });

for (const width of [390, 1440]) {
  const context = await browser.newContext({
    baseURL: url,
    viewport: { width, height: 900 },
    hasTouch: width < 500,
    isMobile: width < 500,
    reducedMotion: 'reduce',
  });
  const page = await context.newPage();
  let at = '/';
  const report = (text) => problems.add(`${at} at ${width} px: ${text}`);
  const json = async (path) => (await context.request.get(`/api/v1${path}`)).json();
  await page.goto('/login');
  await page.getByLabel('User name').fill('admin');
  await page.getByLabel('Password', { exact: true }).fill('e2e admin password');
  await page.keyboard.press('Enter');
  await page.getByRole('heading', { level: 1, name: /needs? attention/ }).waitFor();
  // Only from here on: without a session the page gets a 401, which is an error to the browser.
  page.on('console', (m) => m.type() === 'error' && report(m.text()));
  page.on('pageerror', (err) => report(err.message));
  page.on('request', (r) => r.url().startsWith(url) || report(`request to ${r.url()}`));

  const [machine] = await json('/workloads');
  const [newest] = await json(`/workloads/${machine.id}/snapshots?limit=1`);
  const pages = [
    '/',
    '/workloads',
    `/workloads/${machine.id}`,
    `/snapshots/${newest.id}`,
    '/findings',
    '/scans',
    '/search',
    '/hunts',
    '/sources',
  ].concat('/sources/new', '/protection', '/rules', '/settings/account', '/settings/notifications', '/start?step=done').concat(
    ['backup', 'tell', 'malware', 'machines', 'self', 'practice'].map((step) => `/start?step=${step}`),
  );
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme });
    for (at of pages) {
      await page.goto(at, { waitUntil: 'networkidle' });
      if ((await page.locator('h1').count()) !== 1) report('no single main heading');
      const found = await page.evaluate(() => {
        const out = [];
        if (document.documentElement.scrollWidth > innerWidth) out.push('wider than the window');
        // A finger needs 24 px. Links within a sentence are exempt.
        for (const el of document.querySelectorAll('a, button')) {
          const box = el.getBoundingClientRect();
          if (box.height > 0 && box.height < 24 && !el.closest('p')) out.push(`"${el.textContent}" is ${Math.round(box.height)} px high`);
        }
        return out;
      });
      found.forEach(report);
    }
  }
  await context.close();
}
await browser.close();

if (problems.size > 0) {
  console.error([...problems].join('\n'));
  process.exit(1);
}
console.log('browser: every page is fine');
