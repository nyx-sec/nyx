import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { expect, it } from 'vitest';
import { findingPath, scopedFindingRoute } from '@/api/queries/findings';
import type { Evidence, FindingView, SpanEvidence } from '@/api/types';
import { FindingDetailPage } from '@/pages/FindingDetailPage';

const finding: FindingView = {
  target_id: 'project',
  scan_id: 'review',
  scan_root: '/repo',
  index: 0,
  fingerprint: 'stable',
  path: '/repo/handler.ts',
  line: 8,
  col: 3,
  rule_id: 'taint-flow',
  category: 'Data flow',
  severity: 'Medium',
  triage_state: 'open',
  status: 'open',
  suppressed: false,
  path_validated: true,
  labels: [],
  related_findings: [],
};

const evidence: Evidence = {
  flow_steps: [],
  guards: [],
  sanitizers: [],
  notes: [],
  confidence_limiters: [],
};
const source: SpanEvidence = {
  kind: 'source',
  path: '/repo/handler.ts',
  line: 4,
  col: 5,
  snippet: 'req.body.path',
};
const sink: SpanEvidence = {
  kind: 'sink',
  path: finding.path,
  line: finding.line,
  col: finding.col,
};

function openFinding(report: Partial<FindingView>) {
  const detail = { ...finding, ...report };
  const path = findingPath(detail.index, detail);
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity } },
  });
  client.setQueryData(['findings', 'detail', path], detail);
  client.setQueryData(['finding-history', path], []);
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path={scopedFindingRoute} element={<FindingDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

it.each([
  ['const bytes = await fs.promises.readFile(file)', 'fs.promises.readFile'],
  ['res.json({ data })', 'res.json'],
])('identifies the recorded operation in %s', (snippet, operation) => {
  openFinding({
    message: 'Input reaches a sink',
    evidence: { ...evidence, source, sink: { ...sink, snippet } },
  });
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
    'Request body path reaches ' + operation,
  );
  const fix = screen.queryByRole('heading', { name: 'How to fix' });
  if (operation === 'fs.promises.readFile') {
    expect(fix).toBeVisible();
    expect(screen.getByText(/resolved file is inside/)).toBeVisible();
  } else {
    expect(fix).toBeNull();
  }
});

it('keeps a multiline scanner diagnostic when no trace is recorded', () => {
  openFinding({
    message: 'Unsupported argument type\nExpected a string.\nFound a number.',
  });
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
    /^Unsupported argument type$/,
  );
  expect(screen.getByText('Expected a string. Found a number.')).toBeVisible();
  expect(screen.queryByRole('region', { name: 'Recorded flow' })).toBeNull();
});

it('shows the recorded authentication transition and sink when the source is absent', () => {
  openFinding({
    rule_id: 'state-unauthed-access',
    message: 'Sensitive operation `loadProfile` reached without authentication',
    evidence: {
      ...evidence,
      sink: { ...sink, snippet: 'loadProfile()' },
      state: {
        machine: 'auth',
        subject: 'request',
        from_state: 'unauthed',
        to_state: 'sensitive_operation',
      },
    },
  });
  expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
    'No authentication check recorded before loadProfile',
  );
  const recorded = within(
    screen.getByRole('region', { name: 'Authentication' }),
  );
  expect(recorded.getByText('Unauthenticated')).toBeVisible();
  expect(recorded.getByText('Sensitive operation')).toBeVisible();
  expect(
    recorded.getByRole('button', { name: 'Open sink at handler.ts:8:3' }),
  ).toBeVisible();
  expect(recorded.queryByRole('button', { name: /source/i })).toBeNull();
});

it('uses a matching call step as the source and keeps unknown operations free of generic remediation', () => {
  openFinding({
    evidence: {
      ...evidence,
      source,
      sink: { ...sink, snippet: 'recordResult(entry)' },
      flow_steps: [
        {
          step: 1,
          kind: 'call',
          file: 'handler.ts',
          line: source.line,
          col: source.col,
        },
        {
          step: 2,
          kind: 'assignment',
          file: 'handler.ts',
          line: 6,
          col: 1,
          snippet: 'entry = value',
        },
      ],
    },
  });
  const flow = within(screen.getByRole('region', { name: 'Recorded flow' }));
  expect(
    flow
      .getAllByRole('button')
      .map((button) => button.getAttribute('aria-label')),
  ).toEqual([
    'Open source at handler.ts:4:5',
    'Open step 2, assign at handler.ts:6:1',
    'Open sink at handler.ts:8:3',
  ]);
  expect(flow.getByText('req.body.path')).toBeVisible();
  expect(screen.queryByRole('heading', { name: 'How to fix' })).toBeNull();
});

it.each([false, true])(
  'keeps static confidence and the runtime result distinct (verification recorded: %s)',
  async (verified) => {
    openFinding({
      confidence: 'High',
      evidence: {
        ...evidence,
        symbolic: { verdict: 'Feasible' },
        dynamic_verdict: verified
          ? { finding_id: 'saved', status: 'NotConfirmed' }
          : undefined,
      },
    });
    await userEvent
      .setup()
      .click(screen.getByText('Analysis details', { selector: 'summary' }));
    expect(
      screen.getByText('Static confidence').nextElementSibling,
    ).toHaveTextContent('High');
    expect(
      screen.getByText('Symbolic check').nextElementSibling,
    ).toHaveTextContent('Feasible');
    expect(
      screen.getByText('Runtime verification').nextElementSibling,
    ).toHaveTextContent(verified ? 'Not confirmed' : 'No recorded result');
  },
);

it('shows the omitted steps in place and retains the cross-file boundary in a long flow', async () => {
  openFinding({
    evidence: {
      ...evidence,
      flow_steps: Array.from({ length: 8 }, (_, i) => ({
        step: i + 1,
        file: i < 4 ? 'input.ts' : 'output.ts',
        line: i + 1,
        col: 1,
        kind: i === 0 ? 'source' : i === 7 ? 'sink' : 'assignment',
        is_cross_file: i === 4,
      })),
    },
  });
  const flow = within(screen.getByRole('region', { name: 'Recorded flow' }));
  expect(
    flow.getByRole('button', { name: 'Open step 5, assign at output.ts:5:1' }),
  ).toBeVisible();
  await userEvent
    .setup()
    .click(flow.getByRole('button', { name: 'Show 3 intermediate steps' }));
  expect(
    flow.getByRole('button', { name: 'Open step 2, assign at input.ts:2:1' }),
  ).toBeVisible();
  await userEvent
    .setup()
    .click(flow.getByRole('button', { name: 'Show fewer steps' }));
  expect(
    flow.getByRole('button', { name: 'Show 2 intermediate steps' }),
  ).toBeVisible();
});
