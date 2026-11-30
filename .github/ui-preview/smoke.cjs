const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

async function checkTraceDiff(app, page, data) {
  const [current, previous] = data['/scans'];
  const compare =
    data['/scans/compare?left=' + previous.id + '&right=' + current.id];
  const pair = [
    ...compare.changed_findings,
    ...compare.unchanged_findings,
  ].find(
    (row) =>
      row.trace_baseline_index != null &&
      data['/findings/' + row.index]?.evidence?.flow_steps?.some((step) =>
        step.snippet?.includes('const reply ='),
      ),
  );
  assert.ok(
    pair,
    'The two scans should contain the renamed local in a matched trace',
  );
  await app.locator('aside a[href="/"]').click();
  await app.getByRole('link', { name: 'Trace diff', exact: true }).click();
  const picker = app.getByRole('combobox', { name: 'Matched finding' });
  assert.equal(await picker.inputValue(), '');
  assert.equal(await app.locator('.trace-diff').count(), 0);
  await picker.selectOption(pair.fingerprint);
  const change = app.getByRole('region', { name: 'Replaced' }).first();
  for (const [side, marker, scanId, index] of [
    ['Left', 'const data =', previous.id, pair.trace_baseline_index],
    ['Right', 'const reply =', current.id, pair.index],
  ]) {
    const detail =
      data[
        '/targets/' + pair.target_id + '/scans/' + scanId + '/findings/' + index
      ];
    const snippet = detail.evidence.flow_steps.find((step) =>
      step.snippet?.includes(marker),
    ).snippet;
    const record = change
      .locator('[data-side="' + side + '"] .trace-record')
      .first();
    assert.equal(
      await record.locator('.trace-record-snippet').innerText(),
      snippet,
    );
    await record.locator('summary').focus();
    await page.keyboard.press('Enter');
    await record.getByRole('button', { name: 'Open working tree' }).waitFor();
    await page.keyboard.press('Enter');
  }
  const common = app.locator('.trace-common').first();
  assert.equal(await common.getAttribute('open'), null);
  await common.locator('summary').first().click();
  await common.locator('.trace-record summary').first().waitFor();
  await page.setViewportSize({ width: 320, height: 844 });
  assert.ok(
    await app
      .locator('.trace-diff')
      .evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    'Expanded trace columns should fit the narrow viewport',
  );
  await page.setViewportSize({ width: 1280, height: 720 });
}

async function checkFindingHistory(app, data) {
  const [current, , oldest] = data['/scans'];
  const candidates = data['/findings'].findings;
  const finding = candidates.find((f) => {
    const cells =
      data[
        '/targets/' +
          f.target_id +
          '/scans/' +
          current.id +
          '/findings/' +
          f.index +
          '/history'
      ];
    return (
      cells?.map((cell) => cell.status).join(',') === 'seen,absent,seen' &&
      cells[0].finding_index != null
    );
  });
  assert.ok(
    finding,
    'The sample should contain a uniquely matched returning finding',
  );
  const scanPath = (id, index) =>
    '/targets/' + finding.target_id + '/scans/' + id + '/findings/' + index;
  const href = scanPath(current.id, finding.index);
  await app.locator('aside a[href="/findings"]').click();
  await app.locator('a.finding-title[href="' + href + '"]').click();
  const strip = app.getByRole('region', { name: 'Seen in recent scans' });
  await strip.getByRole('link').first().waitFor();
  assert.deepEqual(
    await strip
      .locator('li')
      .evaluateAll((cells) => cells.map((cell) => cell.dataset.status)),
    ['seen', 'absent', 'seen'],
  );
  const oldLink = strip.getByRole('link');
  assert.equal(await oldLink.count(), 1);
  assert.equal(
    await oldLink.getAttribute('href'),
    scanPath(oldest.id, data[href + '/history'][0].finding_index),
  );
  await oldLink.click();
  await strip.locator('li:only-child [aria-current="step"]').waitFor();
  assert.equal(
    await app.locator('.status-control').getAttribute('data-fingerprint'),
    finding.fingerprint,
  );
}

async function checkReturnInputs(app, page) {
  await app.locator('aside a[href="/config"]').click();
  await app.getByLabel('Theme', { exact: true }).selectOption('dark');
  await app.locator('html[data-theme="dark"]').waitFor();
  await app.locator('aside a[href="/"]').click();
  const coverage = app.getByRole('region', { name: 'Analysis coverage' });
  const banner = app.locator('.overview-health');
  for (const width of [1280, 820, 390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    const card = await coverage.boundingBox();
    const full = await banner.boundingBox();
    assert.ok(
      card &&
        full &&
        Math.abs(card.x - full.x) < 2 &&
        Math.abs(card.width - full.width) < 2,
      'Coverage should span the dashboard at ' + width + 'px',
    );
    assert.ok(
      await coverage.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    );
  }
  await page.setViewportSize({ width: 1280, height: 720 });
  await coverage.getByRole('link', { name: 'Browse functions' }).click();
  await app.getByText('labels.py', { exact: true }).first().click();
  await app
    .getByRole('heading', { name: 'Function inputs', exact: true })
    .waitFor();
  const symbol = app
    .getByRole('button', { name: /^format_label\(2\)/ })
    .first();
  await symbol.waitFor();
  const diagram = app.getByRole('region', {
    name: 'Inputs reaching the return value',
  });
  assert.equal(await diagram.count(), 0);
  await symbol.focus();
  await page.keyboard.press('Enter');
  await diagram.getByText('return', { exact: true }).waitFor();
  assert.deepEqual(await diagram.getByRole('listitem').allTextContents(), [
    'first',
    'last',
  ]);
  await page.setViewportSize({ width: 390, height: 844 });
  const bounds = await diagram.boundingBox();
  assert.ok(
    bounds && bounds.x >= -1 && bounds.x + bounds.width <= 391,
    'The diagram should fit a phone',
  );
  await page.setViewportSize({ width: 1280, height: 720 });
}

// Exercise the published viewer and its sandbox using the exact deployment payload.
async function main() {
  const payload = fs.readFileSync(process.argv[2], 'utf8');
  const offline = process.argv[3] === '--offline';
  const local = offline ? undefined : process.argv[3];
  const data = local ? JSON.parse(payload) : JSON.parse(payload).sample;
  const expected = data['/findings'].findings;
  assert.ok(expected.length >= 2);
  assert.equal(data['/scans'].length, 3);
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
      await banner
        .locator('.health-eyebrow')
        .first()
        .evaluate((el) => getComputedStyle(el).fontFamily),
      await banner.evaluate((el) => getComputedStyle(el).fontFamily),
      'The health heading should use the dashboard typeface',
    );
    assert.equal(
      await banner.locator('.health-grade-letter').innerText(),
      health.grade,
    );
    assert.equal(
      await banner.locator('.health-number').innerText(),
      String(health.score),
    );
    const breakdown = banner.locator('details');
    await breakdown.locator('summary').focus();
    await page.keyboard.press('Enter');
    const fillsBanner = await breakdown.locator('dl').evaluate((rows) => {
      const card = rows.closest('.overview-health');
      const style = getComputedStyle(card);
      const right =
        card.getBoundingClientRect().right -
        parseFloat(style.borderRightWidth) -
        parseFloat(style.paddingRight);
      return Math.abs(right - rows.getBoundingClientRect().right) <= 2;
    });
    assert.ok(
      fillsBanner,
      'The score breakdown should reach the right edge of the card content',
    );
    await page.keyboard.press('Enter');
    const rowLink = app
      .locator('.overview-finding-table .finding-title')
      .first();
    const rowHref = await rowLink.getAttribute('href');
    const chartRow = await app
      .locator('.overview-data-grid')
      .evaluate((grid) => {
        const cards = Array.from(grid.children).map((card) =>
          card.getBoundingClientRect(),
        );
        return cards
          .filter((card) => Math.abs(card.top - cards[0].top) < 1)
          .map((card) => [card.width, card.bottom]);
      });
    assert.ok(chartRow.length >= 2, 'Desktop should show charts side by side');
    assert.ok(
      chartRow.every(
        ([width, bottom]) =>
          Math.abs(width - chartRow[0][0]) <= 1 &&
          Math.abs(bottom - chartRow[0][1]) <= 1,
      ),
      'Peer charts should share their column width and bottom edge',
    );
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
    await checkTraceDiff(app, page, data);
    await checkFindingHistory(app, data);
    await checkReturnInputs(app, page);
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
