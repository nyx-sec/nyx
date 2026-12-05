import type {
  CompareResponse,
  ComparedFinding,
  FlowStep,
} from '../../api/types';
import { sourcePath } from '../../utils/sourceLocation';

// Bounds both the alignment matrix (under 512 KiB) and the rendered step count.
export const MAX_TRACE_STEPS = 500;

export interface TraceHunk {
  kind: 'common' | 'locations' | 'inserted' | 'removed' | 'replaced';
  left: FlowStep[];
  right: FlowStep[];
}

export type TraceFinding = ComparedFinding & {
  target_id: string;
  scan_id: string;
  trace_baseline_index: number;
};

export function canCompareTrace(
  data: CompareResponse,
  row: ComparedFinding,
): row is TraceFinding {
  return (
    data.left_scan.status === 'completed' &&
    data.right_scan.status === 'completed' &&
    data.left_scan.id !== data.right_scan.id &&
    row.scan_id === data.right_scan.id &&
    !!row.target_id &&
    !!row.fingerprint &&
    Number.isSafeInteger(row.index) &&
    row.index >= 0 &&
    row.trace_baseline_index !== undefined &&
    Number.isSafeInteger(row.trace_baseline_index) &&
    row.trace_baseline_index >= 0
  );
}

function stepKey(step: FlowStep, root?: string) {
  // Keep these content fields in sync with saved_trace_changed on the server.
  return JSON.stringify([
    step.kind,
    sourcePath(step.file, root),
    step.function || null,
    step.variable || null,
    step.callee || null,
    step.snippet?.trim() || null,
    !!step.is_cross_file,
  ]);
}

function matchedKind(left: FlowStep, right: FlowStep): 'common' | 'locations' {
  // Without a recorded expression, show both locations when they differ.
  const hasContent = left.snippet?.trim() || left.variable || left.callee;
  return !hasContent && (left.line !== right.line || left.col !== right.col)
    ? 'locations'
    : 'common';
}

/** Align ordered occurrences, preserving repeated steps and each scan's locations. */
export function alignTraces(
  left: FlowStep[],
  right: FlowStep[],
  leftRoot?: string,
  rightRoot?: string,
): TraceHunk[] | null {
  if (left.length > MAX_TRACE_STEPS || right.length > MAX_TRACE_STEPS)
    return null;
  // Intern the keys once to keep each matrix comparison constant-time.
  const ids = new Map<string, number>();
  const idFor = (step: FlowStep, root?: string) => {
    const key = stepKey(step, root);
    let id = ids.get(key);
    if (id === undefined) {
      id = ids.size;
      ids.set(key, id);
    }
    return id;
  };
  const before = left.map((step) => idFor(step, leftRoot));
  const after = right.map((step) => idFor(step, rightRoot));
  const stride = right.length + 1;
  const lengths = new Uint16Array((left.length + 1) * stride);
  for (let i = left.length - 1; i >= 0; i--) {
    for (let j = right.length - 1; j >= 0; j--) {
      const position = i * stride + j;
      lengths[position] =
        before[i] === after[j]
          ? 1 + lengths[position + stride + 1]
          : Math.max(lengths[position + stride], lengths[position + 1]);
    }
  }

  const hunks: TraceHunk[] = [];
  let i = 0;
  let j = 0;
  while (i < left.length || j < right.length) {
    const startLeft = i;
    const startRight = j;
    const common =
      i < left.length && j < right.length && before[i] === after[j];
    const match = common ? matchedKind(left[i], right[j]) : undefined;
    if (common) {
      do {
        i++;
        j++;
      } while (
        i < left.length &&
        j < right.length &&
        before[i] === after[j] &&
        matchedKind(left[i], right[j]) === match
      );
    } else {
      while (i < left.length || j < right.length) {
        if (i < left.length && j < right.length && before[i] === after[j])
          break;
        const position = i * stride + j;
        if (
          j === right.length ||
          (i < left.length &&
            lengths[position + stride] >= lengths[position + 1])
        ) {
          i++;
        } else {
          j++;
        }
      }
    }
    const kind =
      match ??
      (i === startLeft
        ? 'inserted'
        : j === startRight
          ? 'removed'
          : 'replaced');
    hunks.push({
      kind,
      left: left.slice(startLeft, i),
      right: right.slice(startRight, j),
    });
  }
  return hunks;
}
