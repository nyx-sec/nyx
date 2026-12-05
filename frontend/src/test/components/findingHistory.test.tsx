import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { apiGet } from '@/api/client';
import { FindingHistory } from '@/components/data-display/FindingHistory';

vi.mock('@/api/client', () => ({ apiGet: vi.fn() }));

it('links a unique original position and labels duplicates, clean scans, and missing evidence', async () => {
  const cell = { started_at: '2026-06-06T12:30:00Z', finding_index: null };
  vi.mocked(apiGet).mockResolvedValue([
    {
      ...cell,
      scan_id: 'old',
      started_at: '2026-05-01T12:30:00Z',
      status: 'seen',
      match_count: 1,
      finding_index: 7,
    },
    { ...cell, scan_id: 'clean', status: 'absent', match_count: 0 },
    { ...cell, scan_id: 'unsaved', status: 'unavailable', match_count: null },
    { ...cell, scan_id: 'duplicate', status: 'seen', match_count: 3 },
    {
      ...cell,
      scan_id: 'now',
      status: 'seen',
      match_count: 1,
      finding_index: 0,
    },
  ]);
  const client = new QueryClient();
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <FindingHistory
          finding={{ target_id: 'project', scan_id: 'now', index: 0 }}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const strip = within(
    screen.getByRole('region', { name: 'Seen in recent scans' }),
  );
  expect(await strip.findByRole('link')).toHaveAttribute(
    'href',
    '/targets/project/scans/old/findings/7',
  );
  expect(strip.getByText('Previous')).toBeVisible();
  expect(strip.getByText('2 scans ago')).toBeVisible();
  expect(strip.getByText('3 matches')).toBeVisible();
  expect(strip.getByText('Absent')).toBeVisible();
  expect(strip.getByText('Unavailable')).toBeVisible();
  expect(strip.getByText('This scan').parentElement).toHaveAttribute(
    'aria-current',
    'step',
  );
  expect(apiGet).toHaveBeenCalledWith(
    '/targets/project/scans/now/findings/0/history',
    expect.any(AbortSignal),
  );
  client.clear();
});
