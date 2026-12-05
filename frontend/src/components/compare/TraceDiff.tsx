import { FindingLink } from '../ui/FindingLink';
import { useMemo, useState, type ReactNode } from 'react';
import { findingPath, useFinding } from '../../api/queries/findings';
import type {
  CompareResponse,
  CompareScanInfo,
  ComparedFinding,
  FindingView,
  FlowStep,
} from '../../api/types';
import { sourcePath, type SourceLocation } from '../../utils/sourceLocation';
import { CodeViewerModal } from '../../modals/CodeViewerModal';
import { EmptyState } from '../ui/EmptyState';
import { ErrorState } from '../ui/ErrorState';
import { LoadingState } from '../ui/LoadingState';
import {
  alignTraces,
  canCompareTrace,
  MAX_TRACE_STEPS,
  type TraceFinding,
  type TraceHunk,
} from './alignTraces';
import './traceDiff.css';

type Side = 'Left' | 'Right';

function RecordedStep({
  step,
  side,
  finding,
  onOpen,
}: {
  step: FlowStep;
  side: Side;
  finding: FindingView;
  onOpen: (finding: FindingView, location: SourceLocation) => void;
}) {
  const path = sourcePath(step.file, finding.scan_root);
  const location = path
    ? step.line > 0
      ? `${path}:${step.line}:${step.col}`
      : path
    : 'File unavailable';
  return (
    <details className="trace-record">
      <summary
        aria-label={`${side} step ${step.step}, ${step.kind}, ${location}`}
      >
        <span className="trace-record-name">
          <span>
            #{step.step} · {step.kind}
          </span>
          {(step.callee || step.variable) && (
            <code>{step.callee || step.variable}</code>
          )}
        </span>
        <span className="trace-record-location">{location}</span>
        {step.snippet && (
          <code className="trace-record-snippet">{step.snippet}</code>
        )}
      </summary>
      <div className="trace-evidence">
        <span>Recorded evidence · {finding.scan_id}</span>
        {step.function && <code>{step.function}</code>}
        {step.callee && step.variable && <code>{step.variable}</code>}
        {step.is_cross_file && <span>Cross-file step</span>}
        {!step.snippet && <span>No snippet recorded.</span>}
        {path && step.line > 0 && (
          <button
            type="button"
            className="btn btn-sm"
            onClick={() =>
              onOpen(finding, { path, line: step.line, col: step.col })
            }
          >
            Open working tree
          </button>
        )}
      </div>
    </details>
  );
}

function CommonSteps({
  count,
  children,
}: {
  count: number;
  children: () => ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <details
      className="trace-common"
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary>
        {count} common {count === 1 ? 'step' : 'steps'}
      </summary>
      {open && children()}
    </details>
  );
}

function scanLabel(scan: CompareScanInfo) {
  const date = scan.started_at && new Date(scan.started_at);
  if (date && !Number.isNaN(date.getTime())) {
    return date.toLocaleString(undefined, {
      dateStyle: 'medium',
      timeStyle: 'medium',
    });
  }
  return scan.id.length > 12 ? scan.id.slice(0, 8) + '…' : scan.id;
}

const changeLabels: Record<TraceHunk['kind'], string> = {
  common: 'Common',
  locations: 'Different recorded locations',
  inserted: 'Inserted',
  removed: 'Removed',
  replaced: 'Replaced',
};

function SavedTraceDiff({
  left,
  right,
  data,
}: {
  left: FindingView;
  right: FindingView;
  data: CompareResponse;
}) {
  const [workingTree, setWorkingTree] = useState<{
    finding: FindingView;
    location: SourceLocation;
  } | null>(null);
  const leftSteps = left.evidence?.flow_steps;
  const rightSteps = right.evidence?.flow_steps;
  const hunks = useMemo(
    () =>
      leftSteps?.length && rightSteps?.length
        ? alignTraces(leftSteps, rightSteps, left.scan_root, right.scan_root)
        : null,
    [leftSteps, rightSteps, left.scan_root, right.scan_root],
  );
  const sides = (hunk: TraceHunk) => (
    <div className="trace-columns">
      {(['Left', 'Right'] as const).map((side) => {
        const steps = side === 'Left' ? hunk.left : hunk.right;
        const finding = side === 'Left' ? left : right;
        return (
          <div className="trace-side" data-side={side} key={side}>
            {steps.length > 0 && (
              <span className="trace-mobile-side">{side}</span>
            )}
            {steps.map((step, i) => (
              <RecordedStep
                key={i}
                step={step}
                finding={finding}
                side={side}
                onOpen={(finding, location) =>
                  setWorkingTree({ finding, location })
                }
              />
            ))}
          </div>
        );
      })}
    </div>
  );
  return (
    <div className="trace-diff">
      <div className="trace-columns trace-headings">
        {(['Left', 'Right'] as const).map((side) => {
          const finding = side === 'Left' ? left : right;
          return (
            <div key={side}>
              <strong>{side} scan</strong>
              <FindingLink
                to={findingPath(finding.index, finding)}
                aria-label={`Open ${side.toLowerCase()} finding in ${finding.scan_id}`}
                title={finding.scan_id}
              >
                {scanLabel(side === 'Left' ? data.left_scan : data.right_scan)}
              </FindingLink>
              <span>{finding.evidence?.flow_steps?.length || 0} steps</span>
            </div>
          );
        })}
      </div>
      {!leftSteps?.length || !rightSteps?.length ? (
        <EmptyState message="A saved trace is missing from this pair." />
      ) : hunks === null ? (
        <EmptyState
          message={`Side-by-side alignment supports up to ${MAX_TRACE_STEPS} steps per scan. Open either finding to read its full trace.`}
        />
      ) : (
        hunks.map((hunk, i) =>
          hunk.kind === 'common' ? (
            <CommonSteps key={i} count={hunk.left.length}>
              {() => sides(hunk)}
            </CommonSteps>
          ) : (
            <section
              key={i}
              className={`trace-hunk trace-${hunk.kind}`}
              aria-label={changeLabels[hunk.kind]}
            >
              <h3>{changeLabels[hunk.kind]}</h3>
              {sides(hunk)}
            </section>
          ),
        )
      )}
      {workingTree && (
        <CodeViewerModal
          {...workingTree}
          onClose={() => setWorkingTree(null)}
        />
      )}
    </div>
  );
}

function SelectedTrace({
  row,
  data,
}: {
  row: TraceFinding;
  data: CompareResponse;
}) {
  const before = useFinding(row.trace_baseline_index, {
    target_id: row.target_id,
    scan_id: data.left_scan.id,
  });
  const after = useFinding(row.index, row);
  if (before.error || after.error) {
    return (
      <ErrorState
        title="Could not load recorded traces"
        error={before.error || after.error}
        onRetry={() => {
          if (before.error) void before.refetch();
          if (after.error) void after.refetch();
        }}
      />
    );
  }
  if (!before.data || !after.data)
    return <LoadingState message="Loading recorded traces..." />;
  const matches = (f: FindingView, index: number, scan: string) =>
    f.index === index &&
    f.target_id === row.target_id &&
    f.scan_id === scan &&
    f.fingerprint === row.fingerprint;
  if (
    !matches(before.data, row.trace_baseline_index, data.left_scan.id) ||
    !matches(after.data, row.index, row.scan_id)
  ) {
    return (
      <EmptyState message="The saved findings do not match this comparison." />
    );
  }
  return <SavedTraceDiff left={before.data} right={after.data} data={data} />;
}

export function TraceDiff({
  data,
  selectedFingerprint,
  onSelect,
}: {
  data: CompareResponse;
  selectedFingerprint?: string | null;
  onSelect: (row?: ComparedFinding) => void;
}) {
  const rows = useMemo(
    () =>
      [...data.changed_findings, ...data.unchanged_findings]
        .filter((row): row is TraceFinding => canCompareTrace(data, row))
        .sort(
          (a, b) =>
            a.rule_id.localeCompare(b.rule_id) ||
            a.path.localeCompare(b.path) ||
            a.line - b.line,
        ),
    [data],
  );
  if (!rows.length)
    return (
      <EmptyState message="No uniquely matched findings with recorded flow steps in both completed scans." />
    );
  const row = selectedFingerprint
    ? rows.find((item) => item.fingerprint === selectedFingerprint)
    : rows.length === 1
      ? rows[0]
      : undefined;

  return (
    <section
      className="trace-comparison"
      aria-label="Recorded trace comparison"
    >
      <label className="trace-picker">
        Matched finding
        <select
          value={row?.fingerprint || ''}
          onChange={(event) =>
            onSelect(
              rows.find((item) => item.fingerprint === event.target.value),
            )
          }
        >
          {(rows.length > 1 || !row) && (
            <option value="">Select a finding</option>
          )}
          {rows.map((item) => (
            <option key={item.fingerprint} value={item.fingerprint}>
              {sourcePath(item.path, data.scan_root)}:{item.line} ·{' '}
              {item.rule_id}
            </option>
          ))}
        </select>
      </label>
      {selectedFingerprint && !row && (
        <EmptyState message="The selected trace is unavailable in this comparison." />
      )}
      {row && (
        <SelectedTrace
          key={JSON.stringify([
            row.target_id,
            data.left_scan.id,
            row.scan_id,
            row.index,
          ])}
          row={row}
          data={data}
        />
      )}
    </section>
  );
}
