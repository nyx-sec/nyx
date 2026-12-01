import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  act,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { apiGet, apiPost } from '@/api/client';
import { findingPath, scopedFindingRoute } from '@/api/queries/findings';
import type { FindingView } from '@/api/types';
import { FindingDetailPage } from '@/pages/FindingDetailPage';

vi.mock('@/api/client', () => ({ apiGet: vi.fn(), apiPost: vi.fn() }));

it('keeps note drafts separate from status changes and from other findings', async () => {
  const first: FindingView = {
    index: 0,
    target_id: 'project',
    scan_id: 'scan',
    fingerprint: 'first',
    path: 'src/one.rs',
    line: 2,
    col: 1,
    severity: 'High',
    rule_id: 'R1',
    category: 'flow',
    labels: [],
    path_validated: true,
    suppressed: false,
    status: 'open',
    triage_state: 'open',
    triage_note: 'First note',
    related_findings: [],
  };
  const second = {
    ...first,
    index: 1,
    fingerprint: 'second',
    triage_note: 'Second note',
  };
  const firstPath = findingPath(first.index, first);
  const secondPath = findingPath(second.index, second);
  vi.mocked(apiGet).mockImplementation(async (path) =>
    path === firstPath ? { ...first } : { ...second },
  );
  vi.mocked(apiPost).mockImplementation(async (_path, payload) => {
    const body = payload as { state?: string; note?: string };
    if (body.state !== undefined) first.triage_state = body.state;
    if (body.note !== undefined) first.triage_note = body.note;
  });

  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity } },
  });
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[firstPath]}>
        <Link to={secondPath}>Next finding</Link>
        <Routes>
          <Route path={scopedFindingRoute} element={<FindingDetailPage />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const edit = () =>
    fireEvent.click(screen.getByRole('button', { name: 'Edit note' }));
  const input = () => screen.getByRole('textbox', { name: 'Triage note' });
  const save = () =>
    fireEvent.click(screen.getByRole('button', { name: 'Save note' }));

  await screen.findByText('First note');
  edit();
  expect(input()).toHaveValue('First note');
  first.triage_note = 'Updated elsewhere';
  await act(() => client.invalidateQueries({ queryKey: ['findings'] }));
  save();
  expect(apiPost).not.toHaveBeenCalled();
  await screen.findByText('Updated elsewhere');

  edit();
  fireEvent.change(input(), { target: { value: 'Unsaved draft' } });
  fireEvent.click(screen.getByRole('button', { name: 'Current triage open' }));
  fireEvent.click(screen.getByRole('menuitemradio', { name: 'Investigating' }));
  await waitFor(() =>
    expect(apiPost).toHaveBeenCalledWith('/triage', {
      target_id: 'project',
      scan_id: 'scan',
      fingerprints: ['first'],
      state: 'investigating',
    }),
  );
  await screen.findByText('investigating', { selector: '.status-value' });
  expect(input()).toHaveValue('Unsaved draft');
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

  edit();
  expect(input()).toHaveValue('Updated elsewhere');
  fireEvent.change(input(), { target: { value: '' } });
  expect(input()).toHaveValue('');
  // Another reviewer resolves the finding while this draft is open.
  first.triage_state = 'fixed';
  save();
  await screen.findByRole('button', { name: 'Add note' });
  expect(apiPost).toHaveBeenLastCalledWith('/triage', {
    target_id: 'project',
    scan_id: 'scan',
    fingerprints: ['first'],
    note: '',
  });

  await screen.findByRole('button', { name: 'Current triage fixed' });
  fireEvent.click(screen.getByRole('button', { name: 'Add note' }));
  fireEvent.change(input(), { target: { value: 'Edited note' } });
  save();
  await screen.findByText('Edited note', { selector: '.status-current-note' });
  edit();
  fireEvent.change(input(), { target: { value: 'Discarded draft' } });
  // Keep the next route warm so the detail page stays mounted while navigating.
  client.setQueryData(['findings', 'detail', secondPath], second);
  fireEvent.click(screen.getByRole('link', { name: 'Next finding' }));
  await screen.findByText('Second note');
  edit();
  expect(input()).toHaveValue('Second note');
});
