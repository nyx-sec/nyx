import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { ToastProvider } from '@/contexts/ToastContext';
import { TriagePage } from '@/pages/TriagePage';

afterEach(() => vi.unstubAllGlobals());

it('pages through audit decisions while the other tabs load or fail independently', async () => {
  let finishFindings!: (response: Response) => void;
  const pendingFindings = new Promise<Response>((resolve) => {
    finishFindings = resolve;
  });
  const entries = Array.from({ length: 101 }, (_, index) => ({
    id: index + 1,
    fingerprint: `report-${index + 1}`,
    action: 'state_change',
    previous_state: 'open',
    new_state: 'investigating',
    note: `Decision ${index + 1}`,
    timestamp: '2026-01-01T00:00:00Z',
  }));
  entries[0] = { ...entries[0], action: 'edit_note', new_state: 'open' };
  entries[1] = {
    ...entries[1],
    action: 'edit_note',
    new_state: 'open',
    note: '',
  };
  vi.stubGlobal('fetch', async (input: string) => {
    const url = new URL(input, 'http://localhost');
    switch (url.pathname) {
      case '/api/findings':
        return pendingFindings;
      case '/api/triage/suppress':
        return Response.json({ error: 'Rules unavailable' }, { status: 503 });
      case '/api/triage/sync-status':
        return Response.json({ sync_enabled: false });
      case '/api/triage/audit': {
        const page = Number(url.searchParams.get('page'));
        const perPage = Number(url.searchParams.get('per_page'));
        return Response.json({
          entries: entries.slice((page - 1) * perPage, page * perPage),
          total: entries.length,
          page,
          per_page: perPage,
        });
      }
      default:
        throw new Error(`Unexpected request ${input}`);
    }
  });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const user = userEvent.setup();
  render(
    <MemoryRouter>
      <QueryClientProvider client={client}>
        <ToastProvider>
          <TriagePage />
        </ToastProvider>
      </QueryClientProvider>
    </MemoryRouter>,
  );

  expect(screen.getByRole('status')).toHaveTextContent('Loading');
  await user.click(screen.getByRole('button', { name: /^Suppression rules/ }));
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Rules unavailable',
  );
  expect(screen.queryByText('No suppression rules')).toBeNull();
  await user.click(screen.getByRole('button', { name: /^Audit log/ }));
  expect(await screen.findByText('Decision 100')).toBeVisible();
  const noteRow = screen.getByText('Note edited').closest('tr')!;
  expect(within(noteRow).getAllByText('open')).toHaveLength(1);
  expect(within(noteRow).queryByText('→')).toBeNull();
  expect(screen.getByText('Note cleared')).toBeVisible();
  expect(screen.getByRole('button', { name: /Audit log.*101/ })).toBeVisible();
  expect(screen.queryByText('Decision 101')).toBeNull();
  expect(screen.queryByRole('alert')).toBeNull();
  await user.click(screen.getByRole('button', { name: 'Next' }));
  expect(await screen.findByText('Decision 101')).toBeVisible();
  expect(screen.queryByText('Decision 100')).toBeNull();
  expect(screen.getByText('Page 2 of 2')).toBeVisible();
  expect(screen.getByRole('button', { name: 'Next' })).toBeDisabled();

  await user.click(screen.getByRole('button', { name: /^Findings/ }));
  expect(screen.getByRole('status')).toHaveTextContent('Loading');
  finishFindings(
    Response.json({ error: 'Findings unavailable' }, { status: 503 }),
  );
  expect(await screen.findByRole('alert')).toHaveTextContent(
    'Findings unavailable',
  );
  await user.click(screen.getByRole('button', { name: /^Audit log/ }));
  expect(screen.getByText('Decision 101')).toBeVisible();
  expect(screen.queryByRole('alert')).toBeNull();
});
