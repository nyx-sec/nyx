import { Fragment, useState } from 'react';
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
  const boundary = steps.findIndex((s) => s.is_cross_file);
  const indices = steps.map((_, i) => i);
  const folded = isLong
    ? indices.filter(
        (i) =>
          i === 0 ||
          i === steps.length - 1 ||
          i === boundary ||
          steps[i].kind === 'source' ||
          steps[i].kind === 'sink',
      )
    : indices;
  const visible = expanded ? indices : folded;
  return (
    <div className={compact ? 'flow-timeline explorer-flow' : 'flow-timeline'}>
      {visible.map((index, i) => {
        const s = steps[index];
        const gap = index - (visible[i - 1] ?? -1) - 1;
        const color = FLOW_KIND_COLORS[s.kind] || 'var(--text-secondary)';
        const label = FLOW_KIND_LABELS[s.kind] || s.kind;
        const isLast = i === visible.length - 1;
        const isEndpoint = s.kind === 'source' || s.kind === 'sink';

        const path = sourcePath(s.file, scanRoot);
        return (
          <Fragment key={index}>
            {gap > 0 && (
              <button
                type="button"
                className="flow-expand-toggle"
                aria-expanded={false}
                onClick={() => setExpanded(true)}
              >
                Show {gap} intermediate {gap === 1 ? 'step' : 'steps'}
              </button>
            )}
            <button
              type="button"
              onClick={() => onOpenLocation({ path, line: s.line, col: s.col })}
              disabled={!path || s.line < 1}
              aria-label={`Open ${!compact && isEndpoint ? '' : `step ${s.step}, `}${label.toLowerCase()} at ${path}:${s.line}:${s.col}`}
              title={`Open source · ${path}:${s.line}:${s.col}`}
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
                  {!compact && (
                    <span className="flow-step-loc">
                      {path}:{s.line}:{s.col}
                    </span>
                  )}
                  {(compact || !s.snippet) && s.variable && (
                    <span className="flow-step-var">{s.variable}</span>
                  )}
                  {(compact || !s.snippet) &&
                    s.callee &&
                    (compact || s.callee !== s.variable) && (
                      <span className="flow-step-callee">{s.callee}</span>
                    )}
                </span>
                {compact && (
                  <span className="flow-step-loc">
                    {path}:{s.line}:{s.col}
                    {s.function ? ` in ${s.function}` : ''}
                  </span>
                )}
                {s.snippet && (
                  <span className="flow-step-snippet">{s.snippet}</span>
                )}
              </span>
            </button>
          </Fragment>
        );
      })}
      {folded.length < steps.length && expanded && (
        <button
          type="button"
          className="flow-expand-toggle"
          aria-expanded={expanded}
          onClick={() => setExpanded(false)}
        >
          Show fewer steps
        </button>
      )}
    </div>
  );
}
