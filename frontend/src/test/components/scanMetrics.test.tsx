import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import { apiGet } from '@/api/client';
import type { ScanMetricsSnapshot } from '@/api/types';
import { ScanDetailPage } from '@/pages/ScanDetailPage';

vi.mock('@/api/client', () => ({ apiGet: vi.fn() }));
beforeEach(() => vi.clearAllMocks());

function openMetrics(counts: Partial<ScanMetricsSnapshot>, embedded = false) {
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity } },
  });
  const metrics = {
    cfg_nodes: 1,
    call_edges: 2,
    functions_analyzed: 3,
    summaries_reused: 7,
    unresolved_calls: 0,
    ...counts,
  };
  const scan = { id: 'sample', status: 'completed', scan_root: '.' };
  client.setQueryData(['scans'], [scan]);
  client.setQueryData(['scans', scan.id], {
    ...scan,
    metrics: embedded ? metrics : undefined,
  });
  vi.mocked(apiGet).mockResolvedValue(metrics);
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/scans/sample']}>
        <Routes>
          <Route path="/scans/:id" element={<ScanDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(screen.getByRole('button', { name: 'Metrics' }));
}

it('uses embedded metrics and shows measured zero counts without a second request', () => {
  openMetrics({ pass2_units_reused: 4, pass2_units_analyzed: 0 }, true);
  expect(
    screen.getByRole('img', {
      name: 'Pass 2 analysis groups 4 reused · 0 analyzed',
    }),
  ).toBeInTheDocument();
  expect(screen.getByText('Files with reused summaries')).toBeInTheDocument();
  expect(apiGet).not.toHaveBeenCalled();
});

it('fetches older scan metrics and omits the analysis group chart', async () => {
  openMetrics({});
  expect(
    await screen.findByText('Files with reused summaries'),
  ).toBeInTheDocument();
  expect(apiGet).toHaveBeenCalledWith(
    '/scans/sample/metrics',
    expect.any(AbortSignal),
  );
  expect(screen.queryByText('Pass 2 analysis groups')).toBeNull();
});
