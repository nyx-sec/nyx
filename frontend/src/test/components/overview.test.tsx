import { render, screen, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { OverviewPage } from '@/pages/OverviewPage';
import {
  FileOverviewCards,
  HealthScoreCard,
  ScannerQualityPanel,
} from '@/components/overview/OverviewWidgets';

afterEach(() => vi.unstubAllGlobals());

it('distinguishes matching filenames and keeps the original findings links', () => {
  const names = [
    'lib/src/main/java/Provider.java',
    'lib/src/test/java/Provider.java',
    'Provider.java',
    'vendor/Provider.java',
    'lib/Unique&File.java',
  ];
  const files = names.map((name) => ({
    name: '/repo/' + name,
    high: 1,
    medium: 0,
    low: 0,
    score: 10,
    total: 1,
  }));
  render(
    <MemoryRouter>
      <FileOverviewCards files={files} scanRoot="/repo">
        {null}
      </FileOverviewCards>
    </MemoryRouter>,
  );

  const directories = ['main/java', 'test/java', '.', 'vendor', undefined];
  for (const [index, name] of names.entries()) {
    const link = screen.getByRole('link', { name });
    expect(link.querySelector('.top-file-name')?.textContent).toBe(
      name.split('/').pop(),
    );
    expect(link.querySelector('small')?.textContent).toBe(directories[index]);
    expect(link).toHaveAttribute(
      'href',
      '/findings?search=' + encodeURIComponent(files[index].name),
    );
  }
});

it('shows running factor scores, opens score details, and links queue rows and comparison to their results', async () => {
  const overview = {
    state: 'fresh',
    open_by_severity: { HIGH: 1 },
    total_findings: 2,
    health: {
      score: 80,
      grade: 'B',
      components: [
        {
          label: 'Finding density',
          score: 80,
          adjustment: -20,
          detail: '1 high, 1 low',
          weight: 1,
        },
      ],
    },
    latest_scan_id: 'new',
    latest_scan_duration_secs: 0.046,
    previous_scan_id: 'old',
    new_since_last: 2,
    fixed_since_last: 1,
    posture: { reintroduced_count: 1 },
    top_rules: [],
    top_directories: [],
    recent_scans: [
      { id: 'new', status: 'completed', duration_secs: 0.046 },
      { id: 'old', status: 'completed', duration_secs: 0.624 },
    ],
    language_health: [
      { language: 'JavaScript', findings: 2, high: 1, medium: 0, low: 1 },
    ],
    insights: [],
  };
  vi.stubGlobal('fetch', async (input: string) => {
    const url = new URL(input, 'http://localhost');
    if (url.pathname === '/api/overview') return Response.json(overview);
    if (url.pathname === '/api/health')
      return Response.json({ scan_root: '/project' });
    if (url.pathname === '/api/findings') {
      expect(Object.fromEntries(url.searchParams)).toEqual({
        status: 'open',
        sort_by: 'severity',
        sort_dir: 'asc',
        per_page: '3',
      });
      return Response.json({
        scan_root: '/project',
        findings: [
          {
            index: 9,
            target_id: 'example',
            scan_id: 'new',
            rule_id: 'lint-rule',
            path: '/project/src/app.js',
            line: 12,
            severity: 'HIGH',
          },
        ],
      });
    }
    throw new Error('Unexpected request ' + input);
  });
  render(
    <MemoryRouter>
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <OverviewPage onStartScan={() => {}} />
      </QueryClientProvider>
    </MemoryRouter>,
  );
  expect(
    await screen.findByRole('link', { name: 'lint-rule' }),
  ).toHaveAttribute('href', '/targets/example/scans/new/findings/9');
  expect(screen.getByText('src/app.js:12')).toBeInTheDocument();
  expect(
    screen.getByRole('heading', { name: 'Findings by language' }),
  ).toBeVisible();
  expect(
    screen.queryByRole('heading', { name: 'Scan duration' }),
  ).not.toBeInTheDocument();
  expect(
    screen.queryByRole('columnheader', { name: 'Duration' }),
  ).not.toBeInTheDocument();
  expect(screen.getByRole('link', { name: '2 findings' })).toHaveAttribute(
    'href',
    '/findings',
  );
  const factors = screen.getByRole('group', {
    name: 'Score after each factor',
  });
  expect(within(factors).getByText('Finding density')).toBeVisible();
  expect(within(factors).getByText('80')).toBeVisible();
  expect(screen.getByRole('link', { name: /compare scans/i })).toHaveAttribute(
    'href',
    '/scans/compare/old/new',
  );
  expect(screen.getByRole('link', { name: 'Latest scan' })).toHaveAttribute(
    'href',
    '/scans/new',
  );
  expect(screen.getByText(/2 new \(1 returned\)/)).toBeVisible();
  const details = screen.getByText('Score details').closest('details')!;
  expect(details.open).toBe(false);
  screen.getByText('Score details').click();
  expect(details.open).toBe(true);
  expect(screen.getByText('-20')).toBeVisible();
});

it('shows the completed scan when there are no recorded files to grade', () => {
  render(
    <MemoryRouter>
      <HealthScoreCard total={0} />
    </MemoryRouter>,
  );
  expect(screen.getByText('No scanned files recorded')).toBeVisible();
  expect(screen.getByRole('link', { name: '0 findings' })).toHaveAttribute(
    'href',
    '/findings',
  );
  expect(
    screen.queryByRole('group', { name: 'Score after each factor' }),
  ).not.toBeInTheDocument();
  expect(screen.queryByText('Score details')).not.toBeInTheDocument();
});

it('links to the function explorer only when the scan analyzed functions', () => {
  const quality = {
    files_scanned: 4,
    files_skipped: 2,
    parse_success_rate: 1,
    functions_analyzed: 3,
    call_edges: 5,
    unresolved_calls: 1,
    call_resolution_rate: 0.8,
    symex_verified_rate: 0.5,
    symex_breakdown: { confirmed: 1, not_attempted: 1 },
    dynamic_verification: {
      total: 2,
      confirmed: 1,
      partially_confirmed: 0,
      not_confirmed: 1,
      inconclusive: 0,
      unsupported: 0,
    },
  };
  const { rerender } = render(
    <MemoryRouter>
      <ScannerQualityPanel quality={quality} crossFileRatio={0.25} />
    </MemoryRouter>,
  );
  const functions = within(
    screen.getByText('Functions analyzed').parentElement!,
  );
  expect(
    functions.getByRole('link', { name: 'Browse functions' }),
  ).toHaveAttribute('href', '/explorer?panel=symbols');
  expect(screen.getByText('2 with cached summaries')).toBeVisible();
  expect(screen.getByText('1 unresolved')).toBeVisible();
  expect(screen.getByText('25.0%')).toBeVisible();
  expect(screen.getByText('1 of 2 taint findings')).toBeVisible();
  expect(screen.getByText('1 confirmed')).toBeVisible();

  rerender(
    <MemoryRouter>
      <ScannerQualityPanel quality={{ ...quality, functions_analyzed: 0 }} />
    </MemoryRouter>,
  );
  expect(screen.queryByRole('link', { name: 'Browse functions' })).toBeNull();
  expect(functions.getByText('0')).toBeVisible();
});

it('keeps historical grades without presenting legacy weights as additive factors', () => {
  render(
    <MemoryRouter>
      <HealthScoreCard
        total={2}
        health={{
          grade: 'B',
          score: 82,
          components: [
            { label: 'Risk trend', score: 96, detail: '', weight: 0.2 },
          ],
        }}
      />
    </MemoryRouter>,
  );
  expect(screen.getByText('82')).toBeVisible();
  expect(screen.queryByText('Risk trend')).not.toBeInTheDocument();
  expect(screen.queryByText('Score details')).not.toBeInTheDocument();
});
