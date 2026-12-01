import type {
  Evidence,
  FindingView,
  FlowStep,
  SpanEvidence,
} from '../../api/types';
import { sourcePath, type SourceLocation } from '../../utils/sourceLocation';
import { FlowTimeline } from './FlowTimeline';

function recordedSteps(evidence: Evidence, root?: string) {
  const steps: FlowStep[] = [...(evidence.flow_steps ?? [])];
  function include(span: SpanEvidence | undefined, kind: 'source' | 'sink') {
    if (!span) return;
    const matches = (s: FlowStep) =>
      sourcePath(s.file, root) === sourcePath(span.path, root) &&
      s.line === span.line &&
      s.col === span.col;
    const index =
      kind === 'source'
        ? steps.findIndex(matches)
        : steps.map(matches).lastIndexOf(true);
    if (
      index >= 0 &&
      (steps[index].kind === kind ||
        !['sink', 'source'].includes(steps[index].kind))
    ) {
      steps[index] = {
        ...steps[index],
        kind,
        snippet: steps[index].snippet || span.snippet,
      };
      return;
    }
    const endpoint = {
      kind,
      file: span.path,
      line: span.line,
      col: span.col,
      snippet: span.snippet,
      step: kind === 'source' ? 0 : (steps[steps.length - 1]?.step ?? 0) + 1,
    };
    if (kind === 'source') steps.unshift(endpoint);
    else steps.push(endpoint);
  }
  include(evidence.source, 'source');
  include(evidence.sink, 'sink');
  return steps;
}

const stateNames: Record<string, string> = {
  auth: 'Authentication',
  resource: 'Resource lifecycle',
  unauthed: 'Unauthenticated',
  authed: 'Authenticated',
};
function stateName(value: string) {
  return (
    stateNames[value] ||
    value.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase())
  );
}

export function RecordedEvidence({
  finding,
  onOpenLocation,
}: {
  finding: FindingView;
  onOpenLocation: (location: SourceLocation) => void;
}) {
  const evidence = finding.evidence;
  const steps = evidence ? recordedSteps(evidence, finding.scan_root) : [];
  const state = evidence?.state;
  if (!state && !steps.length) return null;
  const heading = state
    ? stateName(state.machine)
    : evidence?.flow_steps?.length || (evidence?.source && evidence?.sink)
      ? 'Recorded flow'
      : 'Recorded location';
  return (
    <section className="finding-record" aria-label={heading}>
      <div className="finding-record-heading">
        <h2>{heading}</h2>
        {steps.length > 1 && <span>{steps.length} steps</span>}
      </div>
      {state && (
        <div className="finding-transition">
          {state.subject && <code>{state.subject}</code>}
          <span>{stateName(state.from_state)}</span>
          <span aria-label="to">→</span>
          <strong>{stateName(state.to_state)}</strong>
        </div>
      )}
      {!!steps.length && (
        <FlowTimeline
          steps={steps}
          scanRoot={finding.scan_root}
          onOpenLocation={onOpenLocation}
        />
      )}
    </section>
  );
}
