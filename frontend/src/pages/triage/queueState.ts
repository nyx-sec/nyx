import type { FindingView } from '../../api/types';

export const SEVERITIES = ['High', 'Medium', 'Low'] as const;

export function stateLabel(s: string): string {
  return s.replace(/_/g, ' ');
}

export function countSeverities(findings: FindingView[]) {
  const counts: Record<string, number> = {};
  for (const finding of findings) {
    const severity = (finding.severity || 'low').toLowerCase();
    counts[severity] = (counts[severity] ?? 0) + 1;
  }
  return counts;
}

export function toggleMembership(
  values: Set<string>,
  value: string,
): Set<string> {
  const next = new Set(values);
  if (!next.delete(value)) next.add(value);
  return next;
}
