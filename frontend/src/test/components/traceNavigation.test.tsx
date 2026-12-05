import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { ExplorerPage } from '@/pages/ExplorerPage';
import { FindingDetailPage } from '@/pages/FindingDetailPage';
import { findingPath, scopedFindingRoute } from '@/api/queries/findings';
import type { FindingView } from '@/api/types';

// Explorer's graph views use WebGL; this regression exercises its code view.
vi.mock('@/graph/rendering/sigma/SigmaGraph', () => ({
  SigmaGraph: () => null,
}));

const source = {
  path: '/repo/input/shared.py',
  line: 1,
  col: 3,
  kind: 'source',
};
const sink = { path: '/repo/output/shared.py', line: 2, col: 7, kind: 'sink' };
const finding: FindingView = {
  index: 0,
  target_id: 'project',
  scan_id: 'scan-1',
  scan_root: '/repo',
  path: sink.path,
  line: sink.line,
  col: sink.col,
  rule_id: 'example-rule',
  fingerprint: 'stable',
  severity: 'HIGH',
  category: 'Security',
  labels: [],
  related_findings: [],
  path_validated: true,
  suppressed: false,
  status: 'open',
  triage_state: 'open',
  evidence: {
    source,
    sink,
    guards: [],
    sanitizers: [],
    notes: [],
    confidence_limiters: [],
    flow_steps: [
      { step: 1, kind: 'source', file: 'input/shared.py', line: 1, col: 3 },
      { step: 2, kind: 'call', file: 'input/shared.py', line: 2, col: 1 },
      {
        step: 3,
        kind: 'sink',
        file: sink.path,
        line: 2,
        col: 7,
        is_cross_file: true,
      },
    ],
  },
};

const detailPath = findingPath(finding.index, finding);

function setup(path: string) {
  const router = createMemoryRouter(
    [
      { path: scopedFindingRoute, element: <FindingDetailPage /> },
      { path: '/explorer', element: <ExplorerPage /> },
    ],
    { initialEntries: [path] },
  );
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn();
  vi.stubGlobal(
    'fetch',
    vi.fn((url: string) => {
      const { pathname, searchParams } = new URL(url, 'http://localhost');
      const path = searchParams.get('path');
      if (pathname === '/api' + detailPath)
        return Promise.resolve(Response.json(finding));
      if (pathname === '/api/targets')
        return Promise.resolve(
          Response.json([{ id: 'project', active: true }]),
        );
      if (pathname === '/api/explorer/findings')
        return Promise.resolve(
          Response.json(
            path === 'output/shared.py'
              ? [
                  {
                    ...finding,
                    message:
                      'unsanitised data flows from req.body.path → fs.readFile',
                  },
                ]
              : [],
          ),
        );
      if (pathname === '/api/explorer/tree' && !path)
        return Promise.resolve(
          Response.json([
            { name: 'shared.py', path: 'input/shared.py', entry_type: 'file' },
          ]),
        );
      if (pathname === '/api/explorer/symbols' && path === 'missing.py')
        return Promise.resolve(Response.json({}, { status: 404 }));
      if (pathname === '/api/explorer/symbols')
        return Promise.resolve(
          Response.json([
            {
              summary_id: '1',
              name: 'loadInput',
              kind: 'function',
              func_kind: 'fn',
            },
            ...['A', 'B', 'B'].map((container, i) => ({
              summary_id: String(i + 2),
              name: 'format',
              kind: 'method',
              container,
              arity: 6,
              func_kind: 'method',
            })),
            {
              summary_id: '5',
              name: '<anon#1>',
              kind: 'function',
              func_kind: 'closure',
              container: 'format',
              arity: 1,
              disambig: 25,
            },
          ]),
        );
      if (pathname === '/api/explorer/return-inputs') {
        expect(searchParams.get('target_id')).toBe('project');
        const id = searchParams.get('summary_id');
        return Promise.resolve(
          Response.json(
            id === '2'
              ? {
                  inputs: [
                    { kind: 'receiver' },
                    ...['first', null, 'third', 'fourth', 'fifth', 'last'].map(
                      (name, index) => ({ kind: 'parameter', index, name }),
                    ),
                  ],
                }
              : id === '3'
                ? { inputs: [] }
                : null,
          ),
        );
      }
      if (pathname === '/api/files') {
        expect(searchParams.get('target_id')).toBe('project');
        const lines = [1, 2, 3].map((number) => ({
          number,
          content: `${path} line ${number}`,
        }));
        return Promise.resolve(
          Response.json({ path, lines, total_lines: lines.length }),
        );
      }
      return Promise.resolve(Response.json([]));
    }),
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
});

it('distinguishes an unavailable tree from an empty project and allows retry', async () => {
  const original = vi.mocked(fetch).getMockImplementation()!;
  let unavailable = true;
  vi.mocked(fetch).mockImplementation((url, init) => {
    if (String(url) === '/api/explorer/tree') {
      return Promise.resolve(
        Response.json([], { status: unavailable ? 503 : 200 }),
      );
    }
    return original(url, init);
  });
  setup('/explorer');
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Could not load files',
  );
  expect(screen.queryByText('Select a file.')).toBeNull();
  unavailable = false;
  fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
  expect(await screen.findByText('No files to browse.')).toBeVisible();
  expect(screen.queryByRole('alert')).toBeNull();
});

it('keeps the file browser available for an invalid analysis link', async () => {
  const router = setup('/explorer?view=cfg&file=missing.py');
  await screen.findByText('missing.py', { selector: 'code' });
  expect(document.querySelector('.explorer-right')).not.toBeInTheDocument();
  expect(screen.getAllByText(/select a file/i)).toHaveLength(1);

  expect(screen.queryByRole('combobox', { name: 'Analysis' })).toBeNull();
  expect(screen.getByRole('button', { name: 'Symbols' })).toBeDisabled();
  fireEvent.click(screen.getByRole('button', { name: 'shared.py' }));
  await screen.findByText('input/shared.py', {
    selector: '.explorer-file-path',
  });
  expect(
    Object.fromEntries(new URLSearchParams(router.state.location.search)),
  ).toEqual({
    view: 'cfg',
    file: 'input/shared.py',
  });
});

it('shows code and indexed symbols before requesting function analysis', async () => {
  setup('/explorer?view=code&file=input/shared.py');
  await screen.findByText('input/shared.py line 1');
  expect(screen.queryByRole('button', { name: 'loadInput' })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Symbols' }));
  expect(
    await screen.findByRole('button', { name: 'loadInput' }),
  ).toBeVisible();
  const debugRequests = () =>
    vi
      .mocked(fetch)
      .mock.calls.map(([url]) => String(url))
      .filter((url) => url.startsWith('/api/debug/'));
  expect(debugRequests()).toEqual([]);

  fireEvent.change(screen.getByRole('combobox', { name: 'Analysis' }), {
    target: { value: 'cfg' },
  });
  await screen.findByText('No functions found in this file.');
  expect(debugRequests()).toEqual([
    '/api/debug/functions?file=input%2Fshared.py',
  ]);
});

it('loads only the selected indexed symbol and reveals additional return inputs on demand', async () => {
  const router = setup('/explorer?view=code&file=input/shared.py');
  fireEvent.click(await screen.findByRole('button', { name: 'Symbols' }));
  const method = await screen.findByRole('button', { name: 'A::format(6)' });
  const requests = () =>
    vi.mocked(fetch).mock.calls.map(([url]) => String(url));
  const summaries = () =>
    requests().filter((url) => url.startsWith('/api/explorer/return-inputs'));
  expect(summaries()).toEqual([]);
  fireEvent.click(method);
  const panel = await screen.findByRole('region', {
    name: 'Inputs reaching the return value',
  });
  expect(await within(panel).findByText('first')).toBeVisible();
  expect(within(panel).getByText('Parameter 2')).toBeVisible();
  expect(within(panel).getByText('Receiver')).toBeVisible();
  expect(within(panel).getByText('last')).not.toBeVisible();
  fireEvent.click(within(panel).getByText('2 more inputs'));
  expect(within(panel).getByText('last')).toBeVisible();
  expect(summaries()).toHaveLength(1);
  expect(new URLSearchParams(router.state.location.search).get('symbol')).toBe(
    '2',
  );

  expect(
    screen.getByRole('button', { name: 'B::format(6) · 2 of 2' }),
  ).toBeVisible();
  fireEvent.click(
    screen.getByRole('button', { name: 'B::format(6) · 1 of 2' }),
  );
  expect(
    await screen.findByText(
      'The index records no inputs reaching this return value.',
    ),
  ).toBeVisible();
  fireEvent.click(
    screen.getByRole('checkbox', { name: 'Show 1 anonymous closure' }),
  );
  fireEvent.click(screen.getByRole('button', { name: 'format::<anon#1>(1)' }));
  expect(
    await screen.findByText(
      'No return-flow summary is available in this index.',
    ),
  ).toBeVisible();
  expect(summaries()).toHaveLength(3);
  expect(requests().filter((url) => url.startsWith('/api/debug/'))).toEqual([]);
});

const functions = [
  { name: 'loadInput', line: 1, container: '', func_kind: 'fn' },
  { name: 'format', line: 2, container: 'A', func_kind: 'method' },
  { name: 'format', line: 3, container: 'B', func_kind: 'method' },
].map((fn) => ({ ...fn, param_count: 0, source_caps: [], sink_caps: [] }));

function stubFunctions() {
  const originalFetch = vi.mocked(fetch).getMockImplementation()!;
  vi.mocked(fetch).mockImplementation((url, init) =>
    String(url).startsWith('/api/debug/functions?')
      ? Promise.resolve(Response.json(functions))
      : originalFetch(url, init),
  );
}

it('preserves the selected symbol across analysis, code, and browser Back', async () => {
  stubFunctions();
  const router = setup(
    '/explorer?view=code&file=input/shared.py&panel=symbols&symbol=1&target_id=project',
  );
  await screen.findByRole('region', {
    name: 'Inputs reaching the return value',
  });
  fireEvent.change(screen.getByRole('combobox', { name: 'Analysis' }), {
    target: { value: 'summaries' },
  });
  expect(await screen.findByRole('combobox', { name: 'Function' })).toHaveValue(
    'loadInput',
  );
  expect(
    vi
      .mocked(fetch)
      .mock.calls.some(
        ([url]) =>
          String(url) ===
          '/api/debug/summaries?file=input%2Fshared.py&function=loadInput',
      ),
  ).toBe(true);

  fireEvent.click(screen.getByRole('button', { name: 'View code' }));
  expect(
    await screen.findByRole('button', { name: 'loadInput' }),
  ).toHaveAttribute('aria-pressed', 'true');
  expect(new URLSearchParams(router.state.location.search).get('symbol')).toBe(
    '1',
  );
  await act(() => router.navigate(-1));
  expect(screen.getByRole('combobox', { name: 'Analysis' })).toHaveValue(
    'summaries',
  );
});

it('guards ambiguous function links and keeps file-level analysis available', async () => {
  stubFunctions();
  setup(
    '/explorer?view=ssa&file=input/shared.py&function=format&target_id=project',
  );
  await screen.findByText(/matches multiple declarations/);
  const ambiguous = screen.getAllByRole('option', { name: /ambiguous name/ });
  expect(ambiguous).toHaveLength(2);
  for (const option of ambiguous) expect(option).toBeDisabled();
  expect(
    vi
      .mocked(fetch)
      .mock.calls.some(([url]) => String(url).startsWith('/api/debug/ssa?')),
  ).toBe(false);
  fireEvent.change(screen.getByRole('combobox', { name: 'Analysis' }), {
    target: { value: 'auth' },
  });
  expect(
    await screen.findByText(/Authorization analysis is disabled/),
  ).toBeVisible();
});

it('opens both endpoints and an intermediate step in their target working tree', async () => {
  setup(detailPath);
  for (const [button, location, selected, marker] of [
    [
      'Open source at input/shared.py:1:3',
      'input/shared.py:1:3',
      1,
      'highlight-source',
    ],
    [
      'Open sink at output/shared.py:2:7',
      'output/shared.py:2:7',
      2,
      'highlight-sink',
    ],
    [
      'Open step 2, call at input/shared.py:2:1',
      'input/shared.py:2:1',
      2,
      'highlight-finding',
    ],
  ] as const) {
    fireEvent.click(await screen.findByRole('button', { name: button }));
    const dialog = screen.getByRole('dialog', {
      name: location,
    });
    const path = location.split(':')[0];
    const row = (
      await within(dialog).findByText(`${path} line ${selected}`)
    ).closest('.code-line');
    expect(row).toHaveClass(marker);
    expect(row).toHaveAttribute('aria-current', 'location');
    if (path === 'input/shared.py') {
      expect(dialog.querySelector('.highlight-sink')).toBeNull();
    } else {
      expect(dialog.querySelector('.highlight-source')).toBeNull();
      expect(dialog.querySelector('.highlight-flow')).toBeNull();
    }
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
  }
});

it('keeps the scoped trace while navigating to another file and back to its sink', async () => {
  const router = setup('/explorer?view=code&file=output/shared.py');
  fireEvent.click(
    await screen.findByRole('button', {
      name: /Request body path reaches fs.readFile/,
    }),
  );
  fireEvent.click(
    await screen.findByRole('button', {
      name: 'Open step 1, source at input/shared.py:1:3',
    }),
  );
  const row = (await screen.findByText('input/shared.py line 1')).closest(
    '.code-line',
  );
  expect(row).toHaveClass('highlight-source');
  expect(row).toHaveAttribute('aria-current', 'location');
  expect(
    screen.getByText('input/shared.py line 2').closest('.code-line'),
  ).toHaveClass('highlight-flow');
  expect(screen.getByRole('link', { name: /View finding/ })).toHaveAttribute(
    'href',
    detailPath,
  );
  expect(
    Object.fromEntries(new URLSearchParams(router.state.location.search)),
  ).toMatchObject({
    file: 'input/shared.py',
    line: '1',
    finding: '0',
    target_id: 'project',
    scan_id: 'scan-1',
  });
  fireEvent.click(
    screen.getByRole('button', {
      name: 'Open step 3, sink at output/shared.py:2:7',
    }),
  );
  expect(
    (await screen.findByText('output/shared.py line 2')).closest('.code-line'),
  ).toHaveClass('highlight-sink');
  expect(
    screen.getByText('output/shared.py line 1').closest('.code-line'),
  ).not.toHaveClass('highlight-source');
});

it('keeps a saved trace from opening a namesake file in another project', async () => {
  setup(
    '/explorer?view=code&file=output/shared.py&finding=0&line=2&target_id=other&scan_id=old',
  );
  expect(
    await screen.findByRole('link', { name: 'Open finding' }),
  ).toHaveAttribute('href', '/targets/other/scans/old/findings/0');
  expect(screen.queryByText('output/shared.py line 2')).not.toBeInTheDocument();
  expect(
    vi
      .mocked(fetch)
      .mock.calls.some(([url]) => String(url).startsWith('/api/files?')),
  ).toBe(false);
});
