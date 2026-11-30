import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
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
          Response.json(path === 'output/shared.py' ? [finding] : []),
        );
      if (pathname === '/api/explorer/symbols')
        return Promise.resolve(
          Response.json([
            { name: 'loadInput', kind: 'function', func_kind: 'fn' },
          ]),
        );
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

it('shows code and indexed symbols before requesting function analysis', async () => {
  setup('/explorer?view=code&file=input/shared.py');
  await screen.findByText('input/shared.py line 1');
  await screen.findByText('loadInput');
  fireEvent.click(screen.getByRole('button', { name: 'Symbols' }));
  expect(screen.getAllByText('loadInput')).toHaveLength(2);
  const debugRequests = () =>
    vi
      .mocked(fetch)
      .mock.calls.map(([url]) => String(url))
      .filter((url) => url.startsWith('/api/debug/'));
  expect(debugRequests()).toEqual([]);

  fireEvent.click(screen.getByRole('button', { name: 'CFG' }));
  await screen.findByText(
    'This file does not expose any functions for function-scoped analysis.',
  );
  expect(debugRequests()).toEqual([
    '/api/debug/functions?file=input%2Fshared.py',
  ]);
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
      name: `Working tree · ${location}`,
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
  fireEvent.click(await screen.findByRole('button', { name: /example-rule/ }));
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
