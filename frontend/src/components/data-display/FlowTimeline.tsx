import { useState } from 'react';
import type { FlowStep } from '../../api/types';
import { sourcePath, type SourceLocation } from '../../utils/sourceLocation';

const FLOW_KIND_COLORS: Record<string, string> = {
  source: 'var(--success)',
  assignment: 'var(--accent)',
  call: 'var(--sev-medium)',
  phi: 'var(--text-tertiary)',
  sink: 'var(--sev-high)',
};

const FLOW_KIND_LABELS: Record<string, string> = {
  source: 'Source',
  assignment: 'Assign',
  call: 'Call',
  phi: 'Phi',
  sink: 'Sink',
};

const FLOW_COLLAPSE_THRESHOLD = 5;

export function FlowTimeline({
  steps,
  scanRoot,
  compact = false,
  onOpenLocation,
}: {
  steps: FlowStep[];
  scanRoot?: string;
  compact?: boolean;
  onOpenLocation: (location: SourceLocation) => void;
}) {
  const [expanded, setExpanded] = useState(
    steps.length <= FLOW_COLLAPSE_THRESHOLD,
  );

  if (steps.length === 0) return null;

  const isLong = !compact && steps.length > FLOW_COLLAPSE_THRESHOLD;
  const visibleSteps: FlowStep[] = (() => {
    if (!isLong || expanded) return steps;
    const firstIdx = steps.findIndex((s) => s.kind === 'source');
    const lastSinkIdx = [...steps]
      .map((s, i) => ({ s, i }))
      .reverse()
      .find(({ s }) => s.kind === 'sink')?.i;
    const picked = new Set<number>();
    if (firstIdx >= 0) picked.add(firstIdx);
    if (lastSinkIdx != null) picked.add(lastSinkIdx);
    picked.add(0);
    picked.add(steps.length - 1);
    return [...picked].sort((a, b) => a - b).map((i) => steps[i]);
  })();

  return (
    <div className={compact ? 'flow-timeline explorer-flow' : 'flow-timeline'}>
      {visibleSteps.map((s, i) => {
        const color = FLOW_KIND_COLORS[s.kind] || 'var(--text-secondary)';
        const label = FLOW_KIND_LABELS[s.kind] || s.kind;
        const isLast = i === visibleSteps.length - 1;
        const isEndpoint = s.kind === 'source' || s.kind === 'sink';

        const path = sourcePath(s.file, scanRoot);
        return (
          <button
            type="button"
            onClick={() => onOpenLocation({ path, line: s.line, col: s.col })}
            disabled={!path || s.line < 1}
            aria-label={`Open step ${s.step}, ${label.toLowerCase()} at ${path}:${s.line}:${s.col}`}
            key={`${s.step}-${i}`}
            className={[
              'flow-step',
              s.is_cross_file ? 'flow-step-cross-file' : '',
              !compact && isEndpoint
                ? `flow-step-endpoint flow-step-${s.kind}`
                : '',
            ]
              .filter(Boolean)
              .join(' ')}
          >
            <span className="flow-step-connector">
              <span className="flow-step-dot" style={{ background: color }} />
              {!isLast && <span className="flow-step-line" />}
            </span>
            <span className="flow-step-card">
              <span className="flow-step-header">
                <span className="flow-step-badge" style={{ color }}>
                  {label}
                </span>
                {!compact && <span className="flow-step-num">#{s.step}</span>}
                {s.variable && (
                  <span className="flow-step-var">{s.variable}</span>
                )}
                {s.callee && (
                  <span className="flow-step-callee">{s.callee}</span>
                )}
              </span>
              <span className="flow-step-loc">
                {path}:{s.line}:{s.col}
                {s.function ? ` in ${s.function}` : ''}
              </span>
              {s.snippet && (
                <span className="flow-step-snippet">{s.snippet}</span>
              )}
            </span>
          </button>
        );
      })}
      {isLong && (
        <button
          type="button"
          className="flow-expand-toggle"
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded
            ? `Collapse (${steps.length} steps)`
            : `Show all ${steps.length} steps`}
        </button>
      )}
    </div>
  );
}
