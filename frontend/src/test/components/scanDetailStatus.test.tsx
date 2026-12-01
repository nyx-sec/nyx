import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { expect, it } from 'vitest';
import { ScanDetailPage } from '@/pages/ScanDetailPage';

it.each(['queued', 'running', 'failed'])(
  'shows the status of a %s scan',
  (status) => {
    const scan = {
      id: 'current',
      started_at: '2026-06-02',
      status,
      scan_root: '.',
      error: status === 'failed' ? 'Scan root is unavailable' : undefined,
    };
    const client = new QueryClient({
      defaultOptions: { queries: { staleTime: Infinity } },
    });
    client.setQueryData(
      ['scans'],
      [{ id: 'previous', status: 'completed', started_at: '2026-06-01' }, scan],
    );
    client.setQueryData(['scans', scan.id], scan);
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/scans/current']}>
          <Routes>
            <Route path="/scans/:id" element={<ScanDetailPage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(screen.getByText(status)).toBeVisible();
    if (scan.error) expect(screen.getByText(scan.error)).toBeVisible();
    expect(
      screen.queryByRole('link', { name: 'Compare with previous' }),
    ).toBeNull();
  },
);
