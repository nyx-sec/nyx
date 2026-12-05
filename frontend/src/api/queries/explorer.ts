import { queryOptions, useQuery } from '@tanstack/react-query';
import { apiGet } from '../client';
import type {
  TreeEntry,
  SymbolEntry,
  ExplorerFinding,
  ReturnInputs,
} from '../types';

export function explorerTreeQuery(path?: string) {
  return queryOptions({
    queryKey: ['explorer', 'tree', path ?? ''],
    queryFn: ({ signal }) => {
      const qs = path ? `?path=${encodeURIComponent(path)}` : '';
      return apiGet<TreeEntry[]>(`/explorer/tree${qs}`, signal);
    },
  });
}

type Hotspot = Pick<TreeEntry, 'path' | 'finding_count' | 'severity_max'>;

export function useExplorerHotspots(active: boolean, targetId?: string) {
  return useQuery({
    queryKey: ['explorer', 'hotspots', targetId],
    queryFn: ({ signal }) => {
      const qs = targetId ? `?target_id=${encodeURIComponent(targetId)}` : '';
      return apiGet<Hotspot[]>(`/explorer/hotspots${qs}`, signal);
    },
    enabled: active,
  });
}

export function useExplorerSymbols(path: string | null, targetId?: string) {
  return useQuery({
    queryKey: ['explorer', 'symbols', path, targetId],
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams({ path: path! });
      if (targetId) qs.set('target_id', targetId);
      return apiGet<SymbolEntry[]>(`/explorer/symbols?${qs}`, signal);
    },
    enabled: !!path,
  });
}

export function useExplorerFindings(path: string | null) {
  return useQuery({
    queryKey: ['explorer', 'findings', path],
    queryFn: ({ signal }) =>
      apiGet<ExplorerFinding[]>(
        `/explorer/findings?path=${encodeURIComponent(path!)}`,
        signal,
      ),
    enabled: !!path,
  });
}

export function useReturnInputs(
  path: string,
  summaryId: string,
  targetId?: string,
) {
  return useQuery({
    queryKey: ['explorer', 'return-inputs', path, summaryId, targetId],
    queryFn: ({ signal }) => {
      const qs = new URLSearchParams({ path, summary_id: summaryId });
      if (targetId) qs.set('target_id', targetId);
      return apiGet<ReturnInputs | null>(
        `/explorer/return-inputs?${qs}`,
        signal,
      );
    },
  });
}
