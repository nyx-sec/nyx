import { mkdir } from 'node:fs/promises';
import { join } from 'node:path';

// Capture the populated ledger-service project prepared by .github/ui-preview/capture.py.
// The caller owns the browser, viewport, theme, server, and output directory.
export async function captureScenes(page, origin, outDir, { stills = true, tour } = {}) {
  await mkdir(outDir, { recursive: true });
  await page.goto(new URL('/', origin).href, { waitUntil: 'domcontentloaded' });
  const sidebar = (path) => page.locator(`aside a[href="${path}"]`);
  const click = (locator) => tour ? tour.click(locator) : locator.click();

  async function save(name, focus) {
    if (!stills && name !== 'overview') return;
    if (!tour) {
      await page.mouse.move(0, 0);
      if (focus) await focus.scrollIntoViewIfNeeded();
    }
    await page.evaluate(async () => {
      await document.fonts.ready;
      await new Promise((resolve) =>
        requestAnimationFrame(() => requestAnimationFrame(resolve)),
      );
    });
    await page.screenshot({
      path: join(outDir, `serve-${name}.png`),
      animations: 'disabled',
      caret: 'hide',
      style: '#nyx-tour-pointer { visibility: hidden !important; }',
    });
    console.log(`Captured ${name}`);
  }

  await page.locator('.overview-health .health-number').filter({ hasText: /^\d+$/ }).waitFor();
  await page.getByRole('link', { name: 'Compare scans', exact: true }).waitFor();
  await page.locator('.overview-finding-table .finding-title').first().waitFor();
  await save('overview');

  if (tour) {
    await tour.start();
    await tour.hold(1800);
    await tour.scrollTo(page.locator('.overview-findings-card'));
    await tour.hold(1400);
  }
  await click(sidebar('/findings'));
  const readFile = page.locator('a.finding-title').filter({ hasText: /req\.body\.path.*readFile$/ });
  await readFile.waitFor();
  await page.locator('a.finding-title').filter({ hasText: /req\.query\.url/ }).waitFor();
  await save('findings-list');
  await tour?.hold(1600);

  await click(readFile);
  const detail = page.locator('.finding-detail');
  await detail.getByRole('heading', { name: 'Request body path reaches readFile', exact: true }).waitFor();
  const flow = detail.getByRole('region', { name: 'Recorded flow' });
  const source = flow.getByRole('button', { name: /^Open source at storage\.ts:/ });
  await source.waitFor();
  await flow.getByRole('button', { name: /^Open sink at storage\.ts:/ }).waitFor();
  await save('finding-detail');
  await tour?.hold(7000);

  await click(source);
  const dialog = page.getByRole('dialog', { name: /^storage\.ts:/ });
  await dialog.locator('.code-line[aria-current="location"] .line-content')
    .filter({ hasText: 'const path = req.body.path' }).waitFor();
  await save('source-preview');
  await tour?.hold(2600);
  await click(dialog.getByRole('button', { name: 'Close', exact: true }));

  await click(detail.getByRole('button', { name: /^Current triage/ }));
  const investigating = detail.locator('.status-group').getByText('Investigating', { exact: true });
  await investigating.waitFor();
  await save('status-menu');
  await tour?.hold(850);
  await click(investigating);
  await detail.locator('.status-trigger-investigating').waitFor();
  await tour?.hold(700);

  await click(sidebar('/triage'));
  const queue = page.locator('.finding-row');
  const reviewed = queue.filter({
    has: page.getByRole('link', { name: 'Request body path reaches readFile', exact: true }),
  });
  await reviewed.getByText('investigating', { exact: true }).waitFor();
  await save('triage');
  await tour?.hold(1700);

  await click(sidebar('/explorer'));
  await click(page.getByRole('button', { name: 'Hotspots', exact: true }));
  const httpClient = page.locator('.explorer-hotspot-list').getByRole('button', { name: /network\/httpClient\.ts/ });
  await httpClient.waitFor();
  await tour?.hold(750);
  await click(httpClient);
  await click(page.locator('.explorer-finding-item').first());
  await page.locator('.code-line[aria-current="location"] .line-content')
    .filter({ hasText: /fetch\(url\)/ }).waitFor();
  await page.locator('.explorer-right').getByRole('link', { name: 'View finding' }).waitFor();
  await save('explorer');
  await tour?.hold(2100);

  await click(sidebar('/scans'));
  const runs = page.locator('.scans-table tbody tr').filter({
    has: page.getByRole('cell', { name: /^completed$/i }),
  });
  await runs.nth(2).waitFor();
  await save('scans');
  await tour?.hold(1150);

  await click(runs.first().getByRole('cell', { name: /^completed$/i }));
  const files = page.locator('.scan-stat-card').filter({ hasText: 'Files Scanned' });
  await files.locator('.scan-stat-value').filter({ hasText: /^[1-9]\d*$/ }).waitFor();
  const compare = page.getByRole('link', { name: 'Compare with previous', exact: true });
  await compare.waitFor();
  await save('scan-detail');
  await tour?.hold(1150);

  await click(compare);
  const changed = page.getByRole('link', { name: 'Trace changed', exact: true });
  await changed.waitFor();
  if (tour) {
    await tour.hold(1200);
    await tour.scrollTo(changed);
    await tour.hold(650);
  }
  await click(changed);
  const replacement = page.getByRole('region', { name: 'Replaced', exact: true }).first();
  await replacement.locator('[data-side="Left"] .trace-record-snippet')
    .filter({ hasText: 'const data =' }).waitFor();
  await replacement.locator('[data-side="Right"] .trace-record-snippet')
    .filter({ hasText: 'const reply =' }).waitFor();
  await tour?.scrollTo(replacement);
  await save('trace-diff', replacement);
  if (tour) {
    await tour.hold(8000);
    await tour.stop();
  }
  if (!stills) return;

  await sidebar('/rules').click();
  await page.locator('a.catalog-row[href="/rules/taint-path-traversal"]').click();
  await page.locator('.catalog-detail').getByText('taint-path-traversal', { exact: true }).waitFor();
  await save('rules');

  await sidebar('/config').click();
  await page.getByRole('combobox', { name: 'Theme', exact: true }).waitFor();
  await page.locator('#config-scanner .config-mono').filter({ hasText: /\S/ }).first().waitFor();
  await save('config');
}
