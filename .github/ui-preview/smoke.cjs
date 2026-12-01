const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

async function backLink(app, label, href) {
  const link = app.getByRole('link', { name: 'Back to ' + label, exact: true });
  assert.equal(await link.getAttribute('href'), href);
  assert.equal((await link.innerText()).replace(/\s+/g, ''), '←' + label);
  return link;
}

async function checkSummaryLayout(app, page, title, items) {
  const header = app.getByRole('banner');
  const heading = header.getByRole('heading', { name: title, level: 1 });
  await heading.waitFor();
  assert.equal(await app.locator('main h1').count(), 0);
  assert.equal(await header.getByRole('button').count(), 2);
  for (const width of [320, 1280]) {
    await page.setViewportSize({ width, height: 844 });
    const fits = await header.evaluate((el, items) => {
      const bounds = el.getBoundingClientRect();
      const boxes = [...el.querySelectorAll('h1, button, ' + items)].map(
        (item) => item.getBoundingClientRect(),
      );
      return boxes.every(
        (box, i) =>
          box.width > 0 &&
          box.height > 0 &&
          box.left >= Math.max(bounds.left, 0) - 1 &&
          box.right <= Math.min(bounds.right, window.innerWidth) + 1 &&
          box.top >= bounds.top - 1 &&
          box.bottom <= bounds.bottom + 1 &&
          boxes
            .slice(i + 1)
            .every(
              (other) =>
                box.right <= other.left + 1 ||
                other.right <= box.left + 1 ||
                box.bottom <= other.top + 1 ||
                other.bottom <= box.top + 1,
            ),
      );
    }, items);
    assert.ok(
      fits,
      title + ' header text and actions should fit at ' + width + 'px',
    );
  }
}

async function checkTriageAndSurface(app, page, data) {
  const header = app.getByRole('banner');
  const high = header.getByRole('group', { name: 'Finding severities' });
  const legend = header.getByRole('list', { name: 'Map legend' });
  const rows = app.locator('.finding-row');
  async function checkHigh(count) {
    await high
      .filter({ hasText: new RegExp('^' + count + '\\s*High$') })
      .waitFor();
    assert.equal((await high.textContent()).trim(), count + ' High');
    assert.deepEqual(
      await rows.locator('.finding-row-sev').allTextContents(),
      Array(count).fill('High'),
    );
  }
  await app.locator('aside a[href="/triage"]').click();
  await checkHigh(4);
  assert.equal(
    await rows.getByText('investigating', { exact: true }).count(),
    1,
  );
  await checkSummaryLayout(app, page, 'Triage', '.triage-sev-stat');
  const state = app.getByRole('button', { name: /^State:/ });
  await state.click();
  await app.getByRole('menuitemradio', { name: /^Open\b/ }).click();
  await checkHigh(3);
  await state.click();
  await app.getByRole('menuitemradio', { name: /^Needs attention\b/ }).click();
  await checkHigh(4);
  const search = app.getByRole('searchbox', { name: 'Search findings' });
  await search.fill('Request body path reaches');
  await checkHigh(2);
  for (const operation of ['readFile', 'res.send']) {
    const f = data['/findings'].findings.find(
      (row) =>
        data['/findings/' + row.index]?.evidence?.sink?.snippet === operation &&
        data['/findings/' + row.index]?.evidence?.source,
    );
    assert.ok(f, 'Missing fixture finding for ' + operation);
    const link = rows.getByRole('link', {
      name: 'Request body path reaches ' + operation,
      exact: true,
    });
    assert.equal(
      await link.getAttribute('href'),
      `/targets/${f.target_id}/scans/${f.scan_id}/findings/${f.index}`,
    );
  }
  await search.fill('storage.ts');
  await checkHigh(3);
  const reviewed = data['/findings'].findings.find(
    (f) => f.triage_state === 'investigating',
  );
  assert.ok(
    reviewed,
    'The sample should include a finding under investigation',
  );
  const rule = app.getByTitle(reviewed.rule_id, { exact: true });
  await rule.click();
  await checkHigh(1);
  assert.equal(await rule.getAttribute('aria-pressed'), 'true');
  await state.click();
  await app.getByRole('menuitemradio', { name: /^Open\s+0$/ }).click();
  await app
    .getByRole('heading', { name: 'No findings match these filters' })
    .waitFor();
  assert.equal(await high.count(), 0);
  await state.click();
  await app.getByRole('menuitemradio', { name: /^Investigating\s+1$/ }).click();
  await checkHigh(1);
  const finding = rows.getByRole('link', {
    name: 'No authentication check recorded before readFile',
    exact: true,
  });
  assert.equal(
    await finding.getAttribute('href'),
    `/targets/${reviewed.target_id}/scans/${reviewed.scan_id}/findings/${reviewed.index}`,
  );
  await finding.click();
  assert.equal(
    await app.locator('.status-control').getAttribute('data-fingerprint'),
    reviewed.fingerprint,
  );
  assert.equal(
    (
      await app.locator('.status-control .status-value').innerText()
    ).toLowerCase(),
    'investigating',
  );
  assert.equal(await high.count(), 0);

  await app.locator('aside a[href="/triage"]').click();
  await checkHigh(4);
  for (const tab of [/^Suppression rules/, /^Audit log/]) {
    await app.getByRole('button', { name: tab }).click();
    assert.equal(await high.count(), 0);
    await app
      .locator('.triage-tabs')
      .getByRole('button', { name: /^Findings/ })
      .click();
    await checkHigh(4);
  }
  await app.locator('aside a[href="/surface"]').click();
  await legend.waitFor();
  assert.equal(await high.count(), 0);
  const mapCounts = ['1 edge', '1 external service', '3 entry points'];
  const counts = legend.getByRole('listitem');
  assert.deepEqual((await counts.allTextContents()).sort(), mapCounts);
  await checkSummaryLayout(app, page, 'Surface', '.surface-legend li');
  await app
    .getByRole('combobox', { name: 'Node kind' })
    .selectOption('external_service');
  assert.equal(await app.locator('.surface-node-card').count(), 1);
  assert.deepEqual((await counts.allTextContents()).sort(), mapCounts);
  await app.locator('aside a[href="/"]').click();
  await app.locator('.overview-health').waitFor();
  assert.equal(await legend.count(), 0);
  await page.setViewportSize({ width: 1280, height: 720 });
}

async function checkScanNavigation(app, page, data) {
  const [current, previous] = data['/scans'];
  await app.locator('aside a[href="/scans"]').click();
  const rows = app.locator('.scans-table tbody tr');
  await rows
    .first()
    .getByRole('cell', { name: /^completed$/i })
    .waitFor();
  await rows.first().click();
  const back = await backLink(app, 'Scans', '/scans');
  const compare = app.getByRole('link', { name: 'Compare with previous' });
  assert.equal(
    await compare.getAttribute('href'),
    `/scans/compare/${previous.id}/${current.id}`,
  );
  const header = app.locator('.page-action-row');
  assert.equal(await header.getByText(/^completed$/i).count(), 0);
  for (const width of [1280, 320]) {
    await page.setViewportSize({ width, height: 844 });
    const action = await compare.boundingBox();
    const row = await header.boundingBox();
    assert.ok(action && row, 'The scan comparison link should be visible');
    const right = action.x + action.width;
    assert.ok(
      action.x >= 0 &&
        right <= width &&
        Math.abs(right - (row.x + row.width)) <= 1,
      'Compare should fit at the right edge of the scan header at ' +
        width +
        'px',
    );
    await compare.click({ trial: true });
  }
  await back.focus();
  await page.keyboard.press('Tab');
  assert.ok(await compare.evaluate((el) => el.matches(':focus-visible')));
  await page.keyboard.press('Enter');
  await app.locator('.compare-header').waitFor();
  await back.press('Enter');
  await rows.first().waitFor();
  await page.setViewportSize({ width: 1280, height: 720 });
}

async function checkCompareAlignment(app, page) {
  const tabs = app.locator('.scan-detail-tabs');
  const summary = app.locator('.compare-summary-grid');
  for (const width of [1920, 820, 320]) {
    await page.setViewportSize({ width, height: 844 });
    const reference = await summary.boundingBox();
    for (const [label, selector] of [
      ['By Rule', '.compare-section'],
      ['By File', '.compare-section'],
      ['Verdict Diff', '#compare-tab-content > :first-child'],
      ['Trace Diff', '.trace-diff'],
      ['By Status', '.compare-section'],
    ]) {
      await tabs.getByRole('button', { name: label, exact: true }).click();
      await tabs.locator('.active').filter({ hasText: label }).waitFor();
      const results = app.locator(selector);
      await results.first().waitFor();
      for (const panel of [tabs, summary, ...(await results.all())]) {
        const box = await panel.boundingBox();
        assert.ok(
          box &&
            reference &&
            box.x >= 0 &&
            box.x + box.width <= width + 1 &&
            Math.abs(box.x - reference.x) <= 1 &&
            Math.abs(box.width - reference.width) <= 1,
          label + ' should align with the summary at ' + width + 'px',
        );
      }
    }
  }
  await page.setViewportSize({ width: 1280, height: 720 });
}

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
  const comparePath = `/scans/compare/${previous.id}/${current.id}`;
  await app.locator('aside a[href="/"]').click();
  const overviewCompare = app.getByRole('link', {
    name: 'Compare scans',
    exact: true,
  });
  assert.equal(await overviewCompare.getAttribute('href'), comparePath);
  await overviewCompare.click();
  await checkCompareAlignment(app, page);
  const detailPath = `/targets/${pair.target_id}/scans/${current.id}/findings/${pair.index}`;
  const row = app.locator(
    '[data-section="changed"] .compare-row-actions:has(> a[href="' +
      detailPath +
      '"])',
  );
  const trace = row.getByRole('link', { name: 'Trace changed', exact: true });
  const href = new URL(
    await trace.getAttribute('href'),
    'https://preview.test',
  );
  assert.equal(href.pathname, comparePath);
  assert.equal(href.searchParams.get('tab'), 'trace');
  assert.equal(href.searchParams.get('trace'), pair.fingerprint);
  await trace.press('Enter');
  const picker = app.getByRole('combobox', { name: 'Matched finding' });
  assert.equal(await picker.inputValue(), pair.fingerprint);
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
  await app.locator('aside a[href="/"]').click();
  await app.getByRole('link', { name: 'Trace diff', exact: true }).click();
  assert.equal(await picker.inputValue(), pair.fingerprint);
  assert.equal(await picker.getByRole('option').count(), 1);
  await change.waitFor();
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

async function checkFindingDetail(app, page, data) {
  await app.locator('aside a[href="/findings"]').click();
  const search = app.getByRole('searchbox');
  await search.fill('storage.ts');
  const rows = data['/findings'].findings.map(
    (f) => data['/findings/' + f.index],
  );
  const detail = app.locator('.finding-detail');
  for (const operation of ['readFile', 'res.send']) {
    const finding = rows.find(
      (f) => f.evidence?.source && f.evidence?.sink?.snippet === operation,
    );
    assert.ok(finding);
    await app
      .locator('a.finding-title[href$="/findings/' + finding.index + '"]')
      .click();
    await detail
      .getByRole('heading', { name: 'Request body path reaches ' + operation })
      .waitFor();
    const source = detail.getByRole('button', {
      name: 'Open source at storage.ts:9:5',
    });
    assert.match(await source.innerText(), /const path = req.body.path/);
    for (const width of [1280, 390, 320]) {
      await page.setViewportSize({ width, height: 800 });
      assert.ok(
        await source.evaluate((el) => {
          const rect = el.getBoundingClientRect();
          return (
            rect.bottom > 0 &&
            rect.bottom < innerHeight &&
            document.documentElement.scrollWidth <= innerWidth + 1
          );
        }),
        'Recorded source should fit on the first screen at ' + width + 'px',
      );
    }
    await page.setViewportSize({ width: 1280, height: 800 });
    await source.press('Enter');
    const dialog = app.getByRole('dialog', {
      name: 'storage.ts:9:5',
    });
    await dialog.locator('.code-line').first().waitFor();
    await page.keyboard.press('Escape');
    assert.ok(await source.evaluate((el) => el === document.activeElement));
    const more = detail
      .locator('summary')
      .filter({ hasText: 'Analysis details' });
    await more.press('Enter');
    await detail.getByText('No recorded result', { exact: true }).waitFor();
    await app.getByRole('link', { name: 'Back to Findings' }).click();
    assert.equal(await search.inputValue(), 'storage.ts');
  }
  const state = rows.find((f) => f.evidence?.state?.machine === 'auth');
  assert.ok(state);
  await app
    .locator('a.finding-title[href$="/findings/' + state.index + '"]')
    .click();
  const transition = detail.getByRole('region', { name: 'Authentication' });
  await transition.getByText('Unauthenticated', { exact: true }).waitFor();
  assert.equal(
    await transition.getByRole('button', { name: /open source/i }).count(),
    0,
  );
}

async function checkExplorerHotspots(app, page, data) {
  await app.locator('aside a[href="/explorer"]').click();
  const network = app.getByRole('button', { name: /^network\b/ });
  assert.equal(await network.getAttribute('aria-expanded'), 'false');
  const hotspots = app.getByRole('button', { name: 'Hotspots', exact: true });
  await hotspots.press('Enter');
  const list = app.locator('.explorer-hotspot-list');
  const paths = ['storage.ts', 'network/httpClient.ts'];
  await list.getByText(paths[1], { exact: true }).waitFor();
  assert.deepEqual(
    await list.locator('.hotspot-name').allTextContents(),
    paths,
  );

  await page.setViewportSize({ width: 390, height: 844 });
  for (const path of paths) {
    const file = list.getByRole('button').filter({ hasText: path });
    assert.ok(
      await file.evaluate((el) => {
        const box = el.getBoundingClientRect();
        return box.left >= -1 && box.right <= innerWidth + 1;
      }),
      'Hotspot should fit the phone viewport: ' + path,
    );
    await file.press('Enter');
    await app.locator('.explorer-file-path[title="' + path + '"]').waitFor();
    const toolbar = await app.locator('.explorer-file-header').boundingBox();
    assert.ok(
      toolbar && toolbar.height <= 104,
      'File toolbar should leave room for code on a phone',
    );
    const code = app.locator('.code-viewer-body .line-content').first();
    const sample = data['/files?path=' + encodeURIComponent(path)];
    await code.filter({ hasText: sample.lines[0].content }).waitFor();
    assert.equal(await code.innerText(), sample.lines[0].content);
    assert.equal(await file.getAttribute('aria-current'), 'true');
  }
  const analysis = app.getByRole('combobox', { name: 'Analysis' });
  assert.equal(await analysis.inputValue(), '');
  await analysis.selectOption('summaries');
  const back = app.getByRole('button', { name: 'View code', exact: true });
  assert.equal(await analysis.inputValue(), 'summaries');
  await back.press('Enter');
  await app.locator('.code-viewer-body .code-line').first().waitFor();
  assert.equal(await analysis.inputValue(), '');
  assert.equal(await back.count(), 0);
  await page.setViewportSize({ width: 1280, height: 720 });
}

async function checkExplorerAlignment(app, page) {
  await app.locator('aside a[href="/explorer"]').click();
  await app.getByRole('button', { name: /^storage\.ts/ }).click();
  const explorer = app.locator('.explorer-page');
  const analysis = explorer.getByRole('combobox', { name: 'Analysis' });
  const edges = () =>
    explorer.evaluate((root) => {
      const bounds = (selector) =>
        root.querySelector(selector).getBoundingClientRect();
      const nav = bounds('.explorer-mode-toggle');
      const row = bounds('.tree-node, .indexed-symbol, .hotspot-item');
      const path = bounds('.explorer-file-path');
      const menu = bounds('.explorer-analysis-select');
      const body = bounds('.explorer-main-body');
      const top = root.getBoundingClientRect().top;
      return [
        nav.left,
        nav.right,
        row.left,
        row.right,
        row.top - top,
        path.left,
        path.top - top,
        menu.left,
        menu.right,
        body.left,
        body.top - top,
      ];
    });
  for (const width of [1440, 1024, 390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    let reference;
    for (const [label, selector] of [
      ['Files', '.tree-node'],
      ['Symbols', '.indexed-symbol'],
      ['Hotspots', '.hotspot-item'],
    ]) {
      await explorer.getByRole('button', { name: label, exact: true }).click();
      await explorer.locator(selector).first().waitFor();
      const current = await edges();
      reference ??= current;
      checkEdges(current, reference, label, width);
    }
    for (const view of ['auth', 'summaries']) {
      await analysis.selectOption(view);
      if (view === 'summaries')
        await explorer.getByRole('combobox', { name: 'Function' }).waitFor();
      checkEdges(await edges(), reference, view, width);
    }
    await explorer
      .getByRole('button', { name: 'View code', exact: true })
      .click();
    await explorer.locator('.explorer-finding-item').first().waitFor();
    checkEdges(await edges(), reference, 'Code', width);
  }
  function checkEdges(actual, expected, view, width) {
    assert.ok(
      actual.every((n, i) => Math.abs(n - expected[i]) <= 1),
      'Explorer controls and pane edges should stay aligned in ' +
        view +
        ' at ' +
        width +
        'px',
    );
  }
  await page.setViewportSize({ width: 1280, height: 720 });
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
  const browse = coverage.getByRole('link', { name: 'Browse functions' });
  assert.equal(await browse.getAttribute('href'), '/explorer?panel=symbols');
  await browse.click();
  await app
    .getByRole('button', { name: 'labels.py', exact: true })
    .press('Enter');
  const symbol = app.getByRole('button', {
    name: 'format_label(2)',
    exact: true,
  });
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
    const fontFamily = (el) => getComputedStyle(el).fontFamily;
    const uiFont = await app.locator('body').evaluate(fontFamily);
    assert.equal(
      await banner
        .getByRole('heading', { name: 'Health score' })
        .evaluate(fontFamily),
      uiFont,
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
    await checkTriageAndSurface(app, page, data);
    await rowLink.click();
    assert.equal(
      await app.locator('.status-control').getAttribute('data-fingerprint'),
      row.fingerprint,
    );
    const reviewTitle = app.locator('.finding-review-title');
    for (const part of ['.severity-pill', 'h1']) {
      await reviewTitle.locator(part).waitFor();
      assert.equal(
        await reviewTitle.locator(part).evaluate(fontFamily),
        uiFont,
      );
    }
    const backToOverview = await backLink(app, 'Overview', '/');
    await backToOverview.press('Enter');
    await app.locator('aside a[href="/findings"]').click();
    assert.equal(
      await app
        .locator('.findings-page .badge-high')
        .first()
        .evaluate(fontFamily),
      uiFont,
      'High severity should use the UI typeface',
    );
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
    assert.match(
      await app
        .locator('.code-modal .line-content')
        .first()
        .evaluate(fontFamily),
      /monospace/i,
      'Source code should use a monospace face',
    );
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
    assert.equal(
      await app
        .getByRole('banner')
        .getByRole('heading', { name: 'Triage', level: 1 })
        .evaluate(fontFamily),
      uiFont,
      'The triage heading should use the UI typeface',
    );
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
    await checkScanNavigation(app, page, data);
    await app.locator('main tbody tr').last().click();
    await app
      .locator('.scan-detail-tabs')
      .getByText('Findings', { exact: true })
      .click();
    assert.equal(
      await app.getByRole('link', { name: 'Compare with previous' }).count(),
      0,
    );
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
    await app.locator('aside a[href="/rules"]').click();
    await app.locator('.catalog-row').first().click();
    const backToRules = await backLink(app, 'Rules', '/rules');
    await backToRules.press('Enter');
    await app
      .locator('.breadcrumb-current[aria-current="page"]')
      .filter({ hasText: /^Rules$/ })
      .waitFor();
    await checkTraceDiff(app, page, data);
    await checkFindingHistory(app, data);
    await checkFindingDetail(app, page, data);
    await checkExplorerHotspots(app, page, data);
    await checkReturnInputs(app, page);
    await checkExplorerAlignment(app, page);
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
main().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
