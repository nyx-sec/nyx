import { QueryClient } from '@tanstack/react-query';
import { expect, it, vi } from 'vitest';
import { apiGet } from '../../api/client';
import { fetchFindingDetail, findingPath } from '../../api/queries/findings';
import type { FindingView } from '../../api/types';

vi.mock('../../api/client', () => ({ apiGet: vi.fn() }));

it('loads and caches the same index independently across scans and projects', async () => {
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity } },
  });
  const scopes = [
    { target_id: 'first', scan_id: 'before' },
    { target_id: 'first', scan_id: 'after' },
    { target_id: 'second', scan_id: 'after' },
  ];
  for (const scope of scopes) {
    const finding = { ...scope, index: 0 } as FindingView;
    vi.mocked(apiGet).mockResolvedValueOnce(finding);
    expect(await fetchFindingDetail(client, 0, undefined, scope)).toBe(finding);
    expect(apiGet).toHaveBeenLastCalledWith(
      `/targets/${scope.target_id}/scans/${scope.scan_id}/findings/0`,
      expect.any(AbortSignal),
    );
  }
  expect(
    await fetchFindingDetail(client, 0, undefined, scopes[0]),
  ).toMatchObject(scopes[0]);
  expect(apiGet).toHaveBeenCalledTimes(3);
  expect(findingPath(0)).toBe('/findings/0');
  client.clear();
});
