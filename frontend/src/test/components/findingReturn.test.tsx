import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createMemoryRouter, RouterProvider } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import { apiGet } from '@/api/client';
import { findingPath, scopedFindingRoute } from '@/api/queries/findings';
import { FindingHistory } from '@/components/data-display/FindingHistory';
import { HeaderBar } from '@/components/layout/HeaderBar';
import { ToastProvider } from '@/contexts/ToastContext';
import { FindingsPage } from '@/pages/FindingsPage';
import { ScanDetailPage } from '@/pages/ScanDetailPage';
import { TriagePage } from '@/pages/TriagePage';

vi.mock('@/api/client', () => ({ apiGet: vi.fn() }));

const finding = {
  index: 3,
  target_id: 'project',
  scan_id: 'current',
  fingerprint: 'entry',
  rule_id: 'sample-rule',
  category: 'Code',
  severity: 'Medium',
  path: 'src/file.js',
  line: 3,
  triage_state: 'investigating',
  related_findings: [],
  labels: [],
};
const detail = findingPath(finding.index, finding);

beforeEach(() => {
  vi.mocked(apiGet).mockImplementation(async (path) => {
    const url = new URL(path, 'http://localhost');
    if (path === detail + '/history')
      return [
        { scan_id: 'old', status: 'seen', finding_index: 7, match_count: 1 },
        {
          scan_id: 'current',
          status: 'seen',
          finding_index: 3,
          match_count: 1,
        },
      ];
    if (path === '/scans/current')
      return { id: 'current', status: 'completed' };
    if (path === '/triage/suppress') return { rules: [] };
    if (path.startsWith('/triage/audit')) return { entries: [], total: 0 };
    if (url.pathname.endsWith('/findings')) {
      const per_page = Number(url.searchParams.get('per_page'));
      return {
        findings: [finding],
        total: per_page === 10000 ? 1 : 55,
        page: Number(url.searchParams.get('page')),
        per_page,
      };
    }
    return [];
  });
});

function open(path: string) {
  const router = createMemoryRouter(
    [
      { path: '/scans/:id', element: <ScanDetailPage /> },
      { path: '/findings', element: <FindingsPage /> },
      { path: '/triage', element: <TriagePage /> },
      {
        path: scopedFindingRoute,
        element: (
          <>
            <HeaderBar />
            <FindingHistory finding={finding} />
          </>
        ),
      },
    ],
    { initialEntries: [path] },
  );
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <ToastProvider>
        <RouterProvider router={router} />
      </ToastProvider>
    </QueryClientProvider>,
  );
  return router;
}

it.each(['title', 'row', 'keyboard'])(
  'returns from a historical occurrence to the filtered Findings page after opening via %s',
  async (entry) => {
    const origin = '/findings?severity=Medium&search=file&page=2&per_page=25';
    const router = open(origin);
    const link = await screen.findByRole('link', { name: 'sample-rule' });
    if (entry === 'title') fireEvent.click(link);
    else if (entry === 'row')
      fireEvent.click(screen.getByText('src/file.js:3'));
    else {
      fireEvent.keyDown(document, { key: 'j' });
      fireEvent.keyDown(document, { key: 'Enter' });
    }
    expect(router.state.location.pathname).toBe(detail);
    fireEvent.click(await screen.findByRole('link', { name: /Open finding/ }));
    expect(router.state.location.pathname).toBe(
      '/targets/project/scans/old/findings/7',
    );
    const back = screen.getByRole('link', { name: 'Back to Findings' });
    expect(back).toHaveAttribute('href', origin);
    fireEvent.click(back);
    expect(await screen.findByText('Page 2 of 3')).toBeVisible();
    expect(screen.getByRole('searchbox')).toHaveValue('file');
  },
);

it('preserves search when opening a row before the debounced request', async () => {
  const router = open('/findings?severity=Medium&sort_by=line');
  const link = await screen.findByRole('link', { name: 'sample-rule' });
  fireEvent.change(screen.getByRole('searchbox'), {
    target: { value: 'storage.ts' },
  });
  expect(router.state.historyAction).toBe('REPLACE');
  expect(
    vi
      .mocked(apiGet)
      .mock.calls.some(([path]) => path.includes('search=storage.ts')),
  ).toBe(false);
  fireEvent.click(link);
  const back = screen.getByRole('link', { name: 'Back to Findings' });
  fireEvent.click(back);
  expect(await screen.findByRole('searchbox')).toHaveValue('storage.ts');
  expect(
    Object.fromEntries(new URLSearchParams(router.state.location.search)),
  ).toEqual({
    sort_by: 'line',
    severity: 'Medium',
    search: 'storage.ts',
  });
});

it('returns to the selected scan findings tab and page', async () => {
  open('/scans/current');
  const user = userEvent.setup();
  await user.click(await screen.findByRole('button', { name: 'Findings' }));
  await user.click(await screen.findByRole('button', { name: 'Next' }));
  await user.click(await screen.findByRole('link', { name: 'sample-rule' }));
  const back = screen.getByRole('link', { name: 'Back to Scan' });
  expect(back).toHaveAttribute('href', '/scans/current?tab=findings&page=2');
  await user.click(back);
  expect(await screen.findByText('Page 2 of 2')).toBeVisible();
});

it('returns to the filtered Triage queue', async () => {
  open('/triage?state=investigating&group=file&rule=sample-rule');
  const user = userEvent.setup();
  await user.type(await screen.findByRole('searchbox'), 'file');
  await user.click(screen.getByRole('link', { name: 'sample-rule' }));
  await user.click(screen.getByRole('link', { name: 'Back to Triage' }));
  expect(await screen.findByRole('searchbox')).toHaveValue('file');
  expect(
    screen.getByRole('button', { name: /State: Investigating/ }),
  ).toBeVisible();
  expect(screen.getByRole('button', { name: /Group by: File/ })).toBeVisible();
});

it('offers Findings when opening a scoped finding directly', () => {
  open(detail);
  expect(
    screen.getByRole('link', { name: 'Back to Findings' }),
  ).toHaveAttribute('href', '/findings');
});
