import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, renderHook, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import type { PropsWithChildren } from 'react';
import {
  useExplorerFindings,
  useExplorerSymbols,
} from '@/api/queries/explorer';
import { SSEProvider } from '@/contexts/SSEContext';
import { useFileTree } from '@/hooks/useFileTree';

afterEach(() => vi.unstubAllGlobals());

it('refreshes indexed symbols, findings and expanded folder counts on scan completion', async () => {
  const stream = new EventTarget();
  vi.stubGlobal(
    'EventSource',
    class {
      addEventListener = stream.addEventListener.bind(stream);
      close() {}
    },
  );
  let version = 1;
  vi.stubGlobal('fetch', async (input: string) => {
    const url = new URL(input, 'http://localhost');
    if (url.pathname === '/api/explorer/tree') {
      const path = url.searchParams.has('path') ? 'src/file.py' : 'src';
      return Response.json([{ path, finding_count: version }]);
    }
    if (url.pathname === '/api/explorer/symbols') {
      return Response.json([{ name: 'symbol' + version }]);
    }
    if (url.pathname === '/api/explorer/findings') {
      return Response.json([{ scan_id: 'scan' + version }]);
    }
    throw new Error('Unexpected request ' + input);
  });
  const client = new QueryClient({
    defaultOptions: { queries: { staleTime: Infinity, retry: false } },
  });
  const { result } = renderHook(
    () => {
      const file = 'src/file.py';
      const tree = useFileTree(file);
      const symbols = useExplorerSymbols(file);
      const findings = useExplorerFindings(file);
      return [
        tree.rootEntries?.[0].finding_count,
        tree.loadedChildren.get('src')?.[0].finding_count,
        symbols.data?.[0].name,
        findings.data?.[0].scan_id,
      ];
    },
    {
      wrapper: ({ children }: PropsWithChildren) => (
        <QueryClientProvider client={client}>
          <SSEProvider>{children}</SSEProvider>
        </QueryClientProvider>
      ),
    },
  );
  await waitFor(() =>
    expect(result.current).toEqual([1, 1, 'symbol1', 'scan1']),
  );
  version = 2;
  act(() => {
    stream.dispatchEvent(new Event('scan_completed'));
  });
  await waitFor(() =>
    expect(result.current).toEqual([2, 2, 'symbol2', 'scan2']),
  );
});
