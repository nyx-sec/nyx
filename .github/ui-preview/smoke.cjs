const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

// Exercise the published viewer and its sandbox using the exact deployment payload.
async function main() {
  const payload = fs.readFileSync(process.argv[2], 'utf8');
  const offline = process.argv[3] === '--offline';
  const local = offline ? undefined : process.argv[3];
  const data = local ? JSON.parse(payload) : JSON.parse(payload).sample;
  const expected = data['/findings'].findings;
  assert.ok(expected.length >= 2);
  assert.ok(data['/scans'].length >= 2);
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', (e) => errors.push(e.message));
    if (offline) {
      await page.context().setOffline(true);
      await page.goto(pathToFileURL(path.resolve(process.argv[4])).href);
    } else {
      await page.route('https://preview.test/**', (route) =>
        route.fulfill({
          contentType: 'text/html',
          path: path.join(__dirname, 'viewer.html'),
        }),
      );
      await page.route('https://api.github.com/**', (route) =>
        route.fulfill({
          contentType: 'application/json',
          body: payload,
        }),
      );
      await page.goto(local || 'https://preview.test/?pr=1', {
        waitUntil: 'domcontentloaded',
      });
    }
    if (!local) {
      const frame = page.locator('iframe');
      await frame.waitFor();
      assert.equal(await frame.getAttribute('sandbox'), 'allow-scripts');
    }
    const app = local ? page : page.frameLocator('iframe');
    await app.locator('aside img[alt="Nyx"]').evaluate((img) => img.decode());
    const banner = app.locator('.overview-health');
    const health = data['/overview'].health;
    assert.equal(
      await banner.locator('.health-grade-letter').innerText(),
      health.grade,
    );
    assert.equal(
      await banner.locator('.health-number').innerText(),
      String(health.score),
    );
    const rowLink = app
      .locator('.overview-finding-table .finding-title')
      .first();
    const rowHref = await rowLink.getAttribute('href');
    const row = expected.find(
      (f) =>
        rowHref ===
        `/targets/${encodeURIComponent(f.target_id)}/scans/${encodeURIComponent(f.scan_id)}/findings/${f.index}`,
    );
    assert.ok(
      row && row.triage_state === 'open',
      'Overview links to an open finding in the current scan',
    );
    await rowLink.click();
    assert.equal(
      await app.locator('.status-control').getAttribute('data-fingerprint'),
      row.fingerprint,
    );
    await app.locator('aside a[href="/findings"]').click();
    const flowFinding = expected
      .map((f) => data['/findings/' + f.index])
      .find(
        (f) => new Set(f.evidence?.flow_steps?.map((s) => s.file)).size > 1,
      );
    assert.ok(flowFinding, 'The fixture must contain a cross-file finding');
    await app
      .locator('a.finding-title[href$="/findings/' + flowFinding.index + '"]')
      .click();
    const status = app.locator('.status-control');
    await status.waitFor();
    assert.equal(
      await status.getAttribute('data-fingerprint'),
      flowFinding.fingerprint,
    );
    const step = flowFinding.evidence.flow_steps.find(
      (s) => s.file !== flowFinding.path,
    );
    const file = path.basename(step.file);
    await app
      .locator('button.flow-step')
      .filter({ hasText: file + ':' + step.line + ':' })
      .first()
      .click();
    await app.locator('.code-modal .code-line').first().waitFor();
    assert.ok(
      (await app.locator('.code-modal-title').innerText()).includes(
        file + ':' + step.line + ':',
      ),
    );
    await page.keyboard.press('Escape');
    async function saveNote(text) {
      await status.locator('.status-note-toggle').click();
      await status.getByRole('textbox', { name: 'Triage note' }).fill(text);
      await status.getByRole('button', { name: 'Save note' }).click();
      if (text)
        await status
          .locator('.status-current-note')
          .filter({ hasText: text })
          .waitFor();
      else await status.getByRole('button', { name: 'Add note' }).waitFor();
    }
    const note = 'Checked against the source.';
    await saveNote(note);
    await app.locator('.status-trigger').click();
    await app
      .locator('.status-group')
      .getByText('Investigating', { exact: true })
      .click();
    await app.locator('.status-trigger-investigating').waitFor();
    assert.ok((await status.innerText()).includes(note));
    await app.locator('aside a[href="/"]').click();
    assert.equal(
      await banner.locator('.health-number').innerText(),
      String(health.score),
    );
    await app.locator('aside a[href="/triage"]').click();
    const importButton = app.getByRole('button', {
      name: 'Import',
      exact: true,
    });
    await importButton.waitFor();
    if (local) {
      await importButton.click();
      await app
        .getByRole('status')
        .filter({ hasText: /Imported \d+ of \d+/ })
        .waitFor();
    }
    await app.locator('aside a[href="/scans"]').click();
    await app.locator('main tbody tr').last().click();
    await app
      .locator('.scan-detail-tabs')
      .getByText('Findings', { exact: true })
      .click();
    const oldScan = data['/scans'].at(-1);
    const olderRows = data['/scans/' + oldScan.id + '/findings'].findings;
    const oldPosition = olderRows.findIndex(
      (f) => !expected.some((current) => current.fingerprint === f.fingerprint),
    );
    assert.ok(
      oldPosition >= 0,
      'The fixture must contain a resolved historical finding',
    );
    const firstOldRow = olderRows[oldPosition];
    await app.locator('main tbody tr').nth(oldPosition).click();
    await status.waitFor();
    assert.equal(
      await status.getAttribute('data-fingerprint'),
      firstOldRow.fingerprint,
    );
    await saveNote('Reviewed the removed finding.');
    await saveNote('');
    assert.equal(await status.locator('.status-current-note').count(), 0);
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
