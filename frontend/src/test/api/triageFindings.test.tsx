import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, renderHook, waitFor } from '@testing-library/react';
import type { PropsWithChildren } from 'react';
import { beforeEach, expect, it, vi } from 'vitest';
import { apiGet, apiPost } from '../../api/client';
import { useBulkTriage } from '../../api/mutations/triage';
import { useTriageFindings } from '../../api/queries/findings';

vi.mock('../../api/client', () => ({ apiGet: vi.fn(), apiPost: vi.fn() }));

const row = { target_id: 'project', scan_id: 'scan', index: 10000 };
const first = {
  scan_root: '/project',
  findings: Array.from({ length: 10000 }, (_, index) => ({ ...row, index })),
  total: 10001,
  page: 1,
  per_page: 10000,
};
const last = { ...first, page: 2, findings: [row] };

function renderTriage() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity } },
  });
  const wrapper = ({ children }: PropsWithChildren) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  );
  return { ...renderHook(useTriageFindings, { wrapper }), wrapper };
}

beforeEach(() => {
  vi.mocked(apiGet).mockReset();
  vi.mocked(apiPost).mockReset();
});

it('includes every finding beyond the first page in scan order', async () => {
  vi.mocked(apiGet).mockResolvedValueOnce(first).mockResolvedValueOnce(last);
  const { result } = renderTriage();
  await waitFor(() => expect(result.current.isSuccess).toBe(true));
  const data = result.current.data!;
  expect(data.findings).toHaveLength(data.total);
  expect(data.findings[data.total - 1]).toEqual(row);
  expect(vi.mocked(apiGet).mock.calls.map(([path]) => path)).toEqual([
    '/findings?page=1&per_page=10000',
    '/findings?page=2&per_page=10000',
  ]);
});

it.each(['scan', 'replacement'])(
  'checks the completed scan around legacy unscoped pages (final scan %s)',
  async (id) => {
    const unscoped = {
      ...first,
      scan_root: undefined,
      findings: first.findings.map(({ index }) => ({ index })),
    };
    const stamp = { id: 'scan', status: 'completed', scan_root: '/project' };
    vi.mocked(apiGet)
      .mockResolvedValueOnce(unscoped)
      .mockResolvedValueOnce([stamp])
      .mockResolvedValueOnce(unscoped)
      .mockResolvedValueOnce({
        ...unscoped,
        page: 2,
        findings: [{ index: row.index }],
      })
      .mockResolvedValueOnce([{ ...stamp, id }]);
    const { result } = renderTriage();
    await waitFor(() => expect(result.current.isPending).toBe(false));
    if (id === 'scan') {
      expect(result.current.data?.findings).toHaveLength(unscoped.total);
    } else {
      expect(result.current.isError).toBe(true);
      expect(result.current.data).toBeUndefined();
    }
  },
);

it('refreshes the state on later pages after a triage decision', async () => {
  let state = 'open';
  vi.mocked(apiGet).mockImplementation(async (path) =>
    path.includes('page=2&')
      ? { ...last, findings: [{ ...row, triage_state: state }] }
      : first,
  );
  vi.mocked(apiPost).mockImplementation(async () => {
    state = 'fixed';
  });
  const { result, wrapper } = renderTriage();
  const mutation = renderHook(useBulkTriage, { wrapper });
  const lastState = () =>
    result.current.data?.findings[row.index]?.triage_state;
  await waitFor(() => expect(lastState()).toBe('open'));
  await act(() =>
    mutation.result.current.mutateAsync({
      target_id: row.target_id,
      scan_id: row.scan_id,
      fingerprints: ['reviewed'],
      state: 'fixed',
    }),
  );
  await waitFor(() => expect(lastState()).toBe('fixed'));
  expect(apiGet).toHaveBeenCalledTimes(4);
});

it.each([{ target_id: 'other-project' }, { scan_id: 'new-scan' }])(
  'rejects pages from a different scope (%j)',
  async (newScope) => {
    vi.mocked(apiGet)
      .mockResolvedValueOnce(first)
      .mockResolvedValueOnce({ ...last, findings: [{ ...row, ...newScope }] });
    const { result } = renderTriage();
    await waitFor(() => expect(result.current.isError).toBe(true));
    expect(result.current.data).toBeUndefined();
  },
);

it('cancels the pending page request when leaving triage', async () => {
  vi.mocked(apiGet)
    .mockResolvedValueOnce(first)
    .mockImplementationOnce(
      (_, signal) =>
        new Promise((_, reject) => {
          signal!.addEventListener('abort', () => reject(signal!.reason));
        }),
    );
  const view = renderTriage();
  await waitFor(() => expect(apiGet).toHaveBeenCalledTimes(2));
  const signal = vi.mocked(apiGet).mock.calls[1][1]!;
  view.unmount();
  expect(signal.aborted).toBe(true);
});
