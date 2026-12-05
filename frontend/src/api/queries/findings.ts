import { useQuery, type QueryClient } from '@tanstack/react-query';
import { apiGet } from '../client';
import type {
  PaginatedFindings,
  FindingView,
  FindingHistoryCell,
  FindingScope,
  FilterValues,
  ScanView,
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

export function useTriageFindings() {
  return useQuery({
    queryKey: ['findings', 'triage'],
    queryFn: async ({ signal }) => {
      // The latest-findings endpoint overlays current decisions on each page.
      const loadPage = (page: number) =>
        apiGet<PaginatedFindings>(
          `/findings${buildQuery({ page, per_page: 10000 })}`,
          signal,
        );
      let first = await loadPage(1);
      if (first.findings.length === first.total) return first;

      // Older list responses omitted scan IDs. Bracket those reads with the
      // active project's completed scan, including a fresh first page.
      const latestCompleted = async () =>
        (await apiGet<ScanView[]>('/scans', signal)).find(
          (scan) => scan.status === 'completed',
        );
      const changed = 'The active scan changed while loading triage findings.';
      let legacyScan: ScanView | undefined;
      if (!first.findings[0]?.scan_id) {
        legacyScan = await latestCompleted();
        if (!legacyScan) throw new Error(changed);
        first = await loadPage(1);
      }

      const scope = first.findings[0];
      const findings = [...first.findings];
      for (let page = 2; findings.length < first.total; page++) {
        signal.throwIfAborted();
        const next = await loadPage(page);
        const nextScope = next.findings[0];
        if (
          !scope ||
          !nextScope ||
          nextScope.target_id !== scope.target_id ||
          nextScope.scan_id !== scope.scan_id ||
          next.total !== first.total ||
          next.scan_root !== first.scan_root
        ) {
          throw new Error(changed);
        }
        findings.push(...next.findings);
      }
      if (legacyScan) {
        const current = await latestCompleted();
        if (
          current?.id !== legacyScan.id ||
          current.scan_root !== legacyScan.scan_root
        ) {
          throw new Error(changed);
        }
      }
      return { ...first, findings, per_page: findings.length };
    },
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
