import { useQuery, type QueryClient } from '@tanstack/react-query';
import { apiGet } from '../client';
import type {
  PaginatedFindings,
  FindingView,
  FindingHistoryCell,
  FindingScope,
  FilterValues,
} from '../types';

export interface FindingsParams {
  page?: number;
  per_page?: number;
  severity?: string;
  category?: string;
  confidence?: string;
  language?: string;
  rule_id?: string;
  status?: string;
  verification?: string;
  search?: string;
  sort_by?: string;
  sort_dir?: string;
}

function buildQuery(params: FindingsParams): string {
  const entries = Object.entries(params).filter(
    ([, v]) => v !== undefined && v !== null && v !== '',
  );
  if (entries.length === 0) return '';
  const qs = new URLSearchParams(
    entries.map(([k, v]) => [k, String(v)]),
  ).toString();
  return `?${qs}`;
}

export function useFindings(params: FindingsParams = {}) {
  return useQuery({
    queryKey: ['findings', params],
    queryFn: ({ signal }) =>
      apiGet<PaginatedFindings>(`/findings${buildQuery(params)}`, signal),
  });
}

export const scopedFindingRoute =
  '/targets/:targetId/scans/:scanId/findings/:id';

export function findingPath(id: number | string, scope?: FindingScope): string {
  if (scope?.target_id && scope.scan_id) {
    return `/targets/${encodeURIComponent(scope.target_id)}/scans/${encodeURIComponent(scope.scan_id)}/findings/${encodeURIComponent(id)}`;
  }
  return `/findings/${encodeURIComponent(id)}`;
}

function findingQuery(
  id: number | string,
  scope?: FindingScope,
  signal?: AbortSignal,
) {
  const path = findingPath(id, scope);
  return {
    queryKey: ['findings', 'detail', path],
    queryFn: ({ signal: querySignal }: { signal: AbortSignal }) =>
      apiGet<FindingView>(path, signal ?? querySignal),
  };
}

export function useFinding(id: number | string, scope?: FindingScope) {
  return useQuery({
    ...findingQuery(id, scope),
    refetchOnMount: scope?.scan_id ? true : 'always',
    enabled: id !== undefined && id !== null && id !== '',
  });
}

export function useFindingHistory(index: number, scope: FindingScope) {
  const path = findingPath(index, scope);
  return useQuery({
    queryKey: ['finding-history', path],
    queryFn: ({ signal }) =>
      apiGet<FindingHistoryCell[]>(`${path}/history`, signal),
    enabled: !!scope.target_id && !!scope.scan_id,
  });
}

export function fetchFindingDetail(
  qc: QueryClient,
  index: number,
  signal?: AbortSignal,
  scope?: FindingScope,
): Promise<FindingView> {
  return qc.fetchQuery(findingQuery(index, scope, signal));
}

export function useFindingFilters() {
  return useQuery({
    queryKey: ['findings', 'filters'],
    queryFn: ({ signal }) => apiGet<FilterValues>('/findings/filters', signal),
  });
}
