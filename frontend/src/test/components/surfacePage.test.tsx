import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import type { SurfaceMap } from '@/api/types';
import { HeaderBar } from '@/components/layout/HeaderBar';
import { HeaderSummaryTarget } from '@/components/layout/PageHeaderSummary';
import { SurfacePage } from '@/pages/SurfacePage';

vi.mock('@/graph/components/SurfaceGraphCanvas', () => ({
  SurfaceGraphCanvas: () => null,
}));

function SurfaceView() {
  const [target, setTarget] = useState<HTMLDivElement | null>(null);
  return (
    <>
      <HeaderBar summaryRef={setTarget} />
      <main>
        <HeaderSummaryTarget.Provider value={target}>
          <SurfacePage />
        </HeaderSummaryTarget.Provider>
      </main>
    </>
  );
}

it('keeps map totals in the header while filtering and inspecting connected nodes', async () => {
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity } },
  });
  const map: SurfaceMap = {
    nodes: ['customers', 'orders'].map((label, index) => ({
      node: 'data_store',
      kind: 'sql',
      label,
      location: { file: 'db.ts', line: index + 1, col: 0 },
    })),
    edges: [{ from: 1, to: 0, kind: 'reads_from' }],
  };
  client.setQueryData(['targets'], []);
  client.setQueryData(['surface'], map);
  const user = userEvent.setup();
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/surface']}>
        <SurfaceView />
      </MemoryRouter>
    </QueryClientProvider>,
  );

  const header = within(screen.getByRole('banner'));
  expect(
    header.getByRole('heading', { level: 1, name: 'Surface' }),
  ).toBeVisible();
  const legend = header.getByRole('list', { name: 'Map legend' });
  expect(
    within(legend)
      .getAllByRole('listitem')
      .map((li) => li.textContent),
  ).toEqual(['2 data stores', '1 edge']);
  const main = within(screen.getByRole('main'));
  expect(main.queryByRole('heading', { level: 1 })).toBeNull();
  expect(main.queryByRole('list', { name: 'Map legend' })).toBeNull();

  await user.type(main.getByRole('searchbox'), 'orders');
  expect(main.queryByRole('button', { name: /customers/ })).toBeNull();
  await user.click(main.getByRole('button', { name: /orders/ }));
  expect(main.getByRole('complementary')).toHaveTextContent(
    'Reads→ sql: customers',
  );
  expect(legend).toHaveTextContent('2 data stores');

  act(() => {
    client.setQueryData(['surface'], { nodes: [], edges: [] });
  });
  expect(await main.findByText('No surface nodes found.')).toBeVisible();
  expect(header.queryByRole('list', { name: 'Map legend' })).toBeNull();
});
