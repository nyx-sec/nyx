import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { OverviewPage } from '@/pages/OverviewPage';
import { HealthScoreCard } from '@/components/overview/OverviewWidgets';

afterEach(() => vi.unstubAllGlobals());

it('opens score details and links severity counts, queue rows, and comparison to their results', async () => {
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
    previous_scan_id: 'old',
    new_since_last: 2,
    fixed_since_last: 1,
    posture: { reintroduced_count: 1 },
    top_rules: [],
    top_directories: [],
    recent_scans: [],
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
        per_page: '5',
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
  expect(screen.getByRole('link', { name: '2 findings' })).toHaveAttribute(
    'href',
    '/findings',
  );
  expect(
    screen.getByRole('link', { name: '1 open high severity finding' }),
  ).toHaveAttribute('href', '/findings?severity=HIGH&status=open');
  expect(
    screen.getByRole('link', { name: /since previous scan/i }),
  ).toHaveAttribute('href', '/scans/compare/old/new');
  expect(screen.getByText('2 new (1 returned)')).toBeVisible();
  const details = screen.getByText('Score details').closest('details')!;
  expect(details.open).toBe(false);
  screen.getByText('Score details').click();
  expect(details.open).toBe(true);
  expect(screen.getByText('-20')).toBeVisible();
});

it('shows the completed scan when there are no recorded files to grade', () => {
  render(
    <MemoryRouter>
      <HealthScoreCard
        total={0}
        openBySeverity={{}}
        latestScanId="empty-scan"
      />
    </MemoryRouter>,
  );
  expect(screen.getByText('No scanned files recorded')).toBeVisible();
  expect(screen.getByRole('link', { name: 'Latest scan' })).toHaveAttribute(
    'href',
    '/scans/empty-scan',
  );
  expect(screen.queryByText('Score details')).not.toBeInTheDocument();
});
