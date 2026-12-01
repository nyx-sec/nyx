import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import userEvent from '@testing-library/user-event';
import { HeaderBar } from '@/components/layout/HeaderBar';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { ScanComparePage } from '@/pages/ScanComparePage';
import { findingPath, scopedFindingRoute } from '@/api/queries/findings';
import { alignTraces, MAX_TRACE_STEPS } from '@/components/compare/alignTraces';
import type { CompareResponse, FindingView, FlowStep } from '@/api/types';

const step = (
  step: number,
  snippet: string,
  file = 'src/data.ts',
): FlowStep => ({
  step,
  line: step + 2,
  col: 0,
  kind: 'assignment',
  file,
  snippet,
});

it('aligns ordered occurrences across renumbering and line shifts, keeping full file identity', () => {
  const old = [
    'first',
    'repeat',
    'repeat',
    'drop',
    'anchor',
    'prior',
    'end',
  ].map((s, i) => step(i + 1, s));
  const current = [
    'first',
    'extra',
    'repeat',
    'repeat',
    'anchor',
    'updated',
    'end',
  ].map((s, i) => step(i + 10, s, '/repo/src/data.ts'));
  const hunks = alignTraces(old, current, '/repo', '/repo');
  expect(hunks?.map((h) => [h.kind, h.left.length, h.right.length])).toEqual([
    ['common', 1, 1],
    ['inserted', 0, 1],
    ['common', 2, 2],
    ['removed', 1, 0],
    ['common', 1, 1],
    ['replaced', 1, 1],
    ['common', 1, 1],
  ]);
  expect(hunks?.flatMap((h) => h.left)).toEqual(old);
  expect(hunks?.flatMap((h) => h.right)).toEqual(current);
  expect(
    alignTraces([old[0]], [{ ...old[0], file: 'other/data.ts' }])?.[0].kind,
  ).toBe('replaced');
  expect(alignTraces([step(1, '')], [step(2, '')])?.[0].kind).toBe('locations');
  expect(
    alignTraces(Array(MAX_TRACE_STEPS + 1).fill(old[0]), current),
  ).toBeNull();
});

const left: FindingView = {
  index: 3,
  fingerprint: 'pair',
  target_id: 'project',
  scan_id: 'left',
  scan_root: '/repo',
  rule_id: 'data-review',
  path: 'src/data.ts',
  line: 4,
  col: 0,
  severity: 'LOW',
  category: 'review',
  labels: [],
  path_validated: false,
  suppressed: false,
  status: 'open',
  triage_state: 'open',
  related_findings: [],
  evidence: {
    notes: [],
    guards: [],
    sanitizers: [],
    confidence_limiters: [],
    flow_steps: [step(1, 'first'), step(2, 'previousValue'), step(3, 'last')],
  },
};
const right: FindingView = {
  ...left,
  scan_id: 'right',
  index: 0,
  evidence: {
    ...left.evidence!,
    flow_steps: [
      step(1, 'first'),
      step(2, 'nextValue', '/repo/src/new.ts'),
      step(3, 'last'),
    ],
  },
};
const listRow = {
  ...right,
  evidence: undefined,
  trace_baseline_index: left.index,
};
const comparison: CompareResponse = {
  left_scan: {
    id: 'left',
    status: 'completed',
    started_at: '2026-10-01T12:00:00Z',
    finding_count: 4,
  },
  right_scan: { id: 'right', status: 'completed', finding_count: 2 },
  summary: {
    new_count: 0,
    fixed_count: 0,
    changed_count: 1,
    unchanged_count: 1,
    severity_delta: {},
  },
  new_findings: [],
  fixed_findings: [],
  changed_findings: [{ ...listRow, changes: [] }],
  unchanged_findings: [
    {
      ...listRow,
      index: 1,
      fingerprint: 'other-pair',
      trace_baseline_index: 1,
    },
  ],
};
const oldURL = '/api' + findingPath(left.index, left);
const newURL = '/api' + findingPath(right.index, right);
const compareURL = '/api/scans/compare?left=left&right=right';

function setup(data = comparison, overrideRight = right, search = '') {
  const fetcher = vi.fn(async (url: string) => {
    if (url === '/api/targets') return Response.json([]);
    if (url === compareURL) return Response.json(data);
    if (url === oldURL) return Response.json(left);
    if (url === newURL) return Response.json(overrideRight);
    if (url === '/api/files?path=src%2Fnew.ts&target_id=project') {
      return Response.json({
        path: 'src/new.ts',
        total_lines: 2,
        lines: [{ number: 2, content: 'workingTreeValue' }],
      });
    }
    throw new Error('Unexpected URL ' + url);
  });
  vi.stubGlobal('fetch', fetcher);
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={['/scans/compare/left/right' + search]}>
        <Routes>
          <Route path={scopedFindingRoute} element={<HeaderBar />} />
          <Route
            path="/scans/compare/:left/:right"
            element={<ScanComparePage />}
          />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return () => fetcher.mock.calls.map(([url]) => url);
}
afterEach(() => vi.unstubAllGlobals());

it('loads just the chosen two saved details and opens recorded evidence without reading current files', async () => {
  Element.prototype.scrollIntoView = vi.fn();
  const requests = setup();
  fireEvent.click(await screen.findByRole('button', { name: 'Trace Diff' }));
  const picker = screen.getByRole('combobox', { name: 'Matched finding' });
  expect(requests()).toEqual([compareURL]);
  fireEvent.change(picker, { target: { value: 'pair' } });
  await screen.findByRole('heading', { name: 'Replaced' });
  expect(requests()).toEqual([compareURL, oldURL, newURL]);

  const common = screen.getAllByText('1 common step')[0].closest('details')!;
  expect(common.open).toBe(false);
  expect(within(common).queryByLabelText(/Left step/)).not.toBeInTheDocument();
  const changed = screen.getByText('nextValue');
  expect(changed.closest('summary')).not.toBeNull();
  expect(changed.closest('details')!.open).toBe(false);
  fireEvent.click(within(common).getByText('1 common step'));
  expect(common.open).toBe(true);
  fireEvent.click(
    await within(common).findByLabelText(
      'Left step 1, assignment, src/data.ts:3:0',
    ),
  );
  expect(within(common).getAllByText('first')[0].closest('details')!.open).toBe(
    true,
  );
  fireEvent.click(
    screen.getByLabelText('Right step 2, assignment, src/new.ts:4:0'),
  );
  const evidence = screen.getByText('nextValue').closest('details')!;
  expect(evidence.open).toBe(true);
  expect(within(evidence).getAllByText('nextValue')).toHaveLength(1);
  expect(
    within(evidence).getByText('Recorded evidence · right'),
  ).toBeInTheDocument();
  expect(requests()).toEqual([compareURL, oldURL, newURL]);
  const user = userEvent.setup();
  const opener = within(evidence).getByRole('button', {
    name: 'Open working tree',
  });
  await user.click(opener);
  const dialog = screen.getByRole('dialog', {
    name: 'src/new.ts:4:0',
  });
  await within(dialog).findByText('Saved at scan time');
  expect(within(dialog).getByText('nextValue')).toBeVisible();
  expect(within(dialog).queryByText('workingTreeValue')).toBeNull();
  expect(requests().slice(-1)[0]).toBe(
    '/api/files?path=src%2Fnew.ts&target_id=project',
  );
  const close = within(dialog).getByRole('button', { name: 'Close' });
  expect(close).toHaveFocus();
  await user.tab();
  expect(close).toHaveFocus();
  await user.tab({ shift: true });
  expect(close).toHaveFocus();
  await user.keyboard('{Escape}');
  expect(opener).toHaveFocus();
});

it('returns to the selected trace pair after opening its older finding', async () => {
  const requests = setup({
    ...comparison,
    changed_findings: [{ ...listRow, trace_changed: true, changes: [] }],
  });
  const user = userEvent.setup();
  const link = await screen.findByRole('link', { name: 'Trace changed' });
  expect(link).toHaveAttribute(
    'href',
    '/scans/compare/left/right?tab=trace&trace=pair',
  );
  expect(requests()).toEqual([compareURL]);
  await user.click(link);
  await user.click(
    await screen.findByRole('link', { name: 'Open left finding in left' }),
  );
  const back = screen.getByRole('link', { name: 'Back to Compare scans' });
  expect(back).toHaveAttribute(
    'href',
    '/scans/compare/left/right?tab=trace&trace=pair',
  );
  await user.click(back);
  expect(
    await screen.findByRole('combobox', { name: 'Matched finding' }),
  ).toHaveValue('pair');
  expect(
    await screen.findByRole('heading', { name: 'Replaced' }),
  ).toBeVisible();
});

it('opens the only saved pair directly when no pair was specified', async () => {
  const requests = setup(
    { ...comparison, unchanged_findings: [] },
    right,
    '?tab=trace',
  );
  await screen.findByRole('heading', { name: 'Replaced' });
  expect(screen.getByRole('combobox', { name: 'Matched finding' })).toHaveValue(
    'pair',
  );
  expect(requests()).toEqual([compareURL, oldURL, newURL]);
});

it('keeps an unavailable explicit selection from silently opening another pair', async () => {
  const requests = setup(
    { ...comparison, unchanged_findings: [] },
    right,
    '?tab=trace&trace=missing',
  );
  await screen.findByText(
    'The selected trace is unavailable in this comparison.',
  );
  expect(screen.getByRole('combobox', { name: 'Matched finding' })).toHaveValue(
    '',
  );
  expect(requests()).toEqual([compareURL]);
});

it('links to both saved findings when a changed trace exceeds the alignment limit', async () => {
  setup(
    {
      ...comparison,
      changed_findings: [{ ...listRow, trace_changed: true, changes: [] }],
      unchanged_findings: [],
    },
    {
      ...right,
      evidence: {
        ...right.evidence!,
        flow_steps: Array(MAX_TRACE_STEPS + 1).fill(step(1, 'nextValue')),
      },
    },
  );
  await userEvent.click(
    await screen.findByRole('link', { name: 'Trace changed' }),
  );
  await screen.findByText(/Side-by-side alignment supports up to 500 steps/);
  expect(
    screen.getByRole('link', { name: 'Open left finding in left' }),
  ).toHaveAttribute('href', findingPath(left.index, left));
  expect(
    screen.getByRole('link', { name: 'Open right finding in right' }),
  ).toHaveAttribute('href', findingPath(right.index, right));
});

it('keeps ambiguous matches out of trace selection', async () => {
  const requests = setup({
    ...comparison,
    changed_findings: [],
    unchanged_findings: [{ ...listRow, trace_baseline_index: undefined }],
  });
  fireEvent.click(await screen.findByRole('button', { name: 'Trace Diff' }));
  expect(screen.getByText(/No uniquely matched/)).toBeInTheDocument();
  expect(requests()).toEqual([compareURL]);
});

it('rejects mismatched returned scope or identity before showing saved evidence', async () => {
  setup(comparison, { ...right, target_id: 'different-project' });
  fireEvent.click(await screen.findByRole('link', { name: 'Compare trace' }));
  await screen.findByText('The saved findings do not match this comparison.');
  expect(screen.queryByText('nextValue')).not.toBeInTheDocument();
});
