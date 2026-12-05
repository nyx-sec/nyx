// Evidence types (from src/evidence.rs)
export type Confidence = 'Low' | 'Medium' | 'High';
export type FlowStepKind = 'source' | 'assignment' | 'call' | 'phi' | 'sink';

// Dynamic verification types (from src/evidence.rs VerifyStatus / VerifyResult)
export type VerifyStatus =
  | 'Confirmed'
  | 'PartiallyConfirmed'
  | 'NotConfirmed'
  | 'Inconclusive'
  | 'Unsupported';

export interface AttemptSummary {
  payload_label: string;
  exit_code?: number;
  timed_out: boolean;
  triggered: boolean;
  sink_hit?: boolean;
}

export interface VerifyResult {
  finding_id: string;
  status: VerifyStatus;
  triggered_payload?: string;
  /** Typed UnsupportedReason (PascalCase string) */
  reason?: string;
  /** Typed InconclusiveReason (PascalCase string) */
  inconclusive_reason?: string;
  detail?: string;
  attempts?: AttemptSummary[];
  toolchain_match?: string;
}

export interface DynamicVerificationSummary {
  total: number;
  confirmed: number;
  partially_confirmed: number;
  not_confirmed: number;
  inconclusive: number;
  unsupported: number;
}

export interface FlowStep {
  step: number;
  kind: FlowStepKind;
  file: string;
  line: number;
  col: number;
  snippet?: string;
  variable?: string;
  callee?: string;
  function?: string;
  is_cross_file?: boolean;
}

export interface SpanEvidence {
  path: string;
  line: number;
  col: number;
  kind: string;
  snippet?: string;
}

export interface StateEvidence {
  machine: string;
  subject?: string;
  from_state: string;
  to_state: string;
}

export interface Evidence {
  trace_file_hashes?: Record<string, string>;
  symbolic?: { verdict: string };
  source?: SpanEvidence;
  sink?: SpanEvidence;
  guards: SpanEvidence[];
  sanitizers: SpanEvidence[];
  state?: StateEvidence;
  notes: string[];
  flow_steps: FlowStep[];
  explanation?: string;
  confidence_limiters: string[];
  /** Dynamic verification result; present only when --verify was active. */
  dynamic_verdict?: VerifyResult;
}

// Finding types
export interface FileVersion {
  content_hash?: string;
  modified_at?: string | null;
}

export interface CodeContextView extends FileVersion {
  start_line: number;
  lines: string[];
  highlight_line: number;
}

export interface RelatedFindingView {
  message?: string;
  index: number;
  rule_id: string;
  path: string;
  line: number;
  severity: string;
}

// Baseline / patch-validation types (M6.5)
export type VerdictTransition =
  | 'New'
  | 'Unchanged'
  | 'Resolved'
  | 'Regressed'
  | 'FlippedConfirmed'
  | 'FlippedNotConfirmed';

export interface VerdictDiffEntry extends FindingScope {
  index: number;
  stable_hash: number;
  path: string;
  line: number;
  rule_id: string;
  baseline_status?: VerifyStatus;
  current_status?: VerifyStatus;
  transition: VerdictTransition;
}

export interface FindingScope {
  target_id?: string;
  scan_id?: string;
}

export interface FindingHistoryCell {
  scan_id: string;
  started_at: string | null;
  status: 'seen' | 'absent' | 'unavailable';
  match_count: number | null;
  finding_index: number | null;
}

export interface FindingView extends FindingScope {
  scan_started_at?: string;
  scan_root?: string;
  index: number;
  fingerprint: string;
  portable_fingerprint?: string;
  /** Blake3-derived stable cross-commit identity (M6.5). */
  stable_hash?: number;
  path: string;
  line: number;
  col: number;
  severity: string;
  rule_id: string;
  category: string;
  confidence?: Confidence;
  rank_score?: number;
  message?: string;
  labels: [string, string][];
  path_validated: boolean;
  suppressed: boolean;
  language?: string;
  status: string;
  triage_state: string;
  triage_note?: string;
  code_context?: CodeContextView;
  evidence?: Evidence;
  dynamic_verdict?: VerifyResult;
  guard_kind?: string;
  rank_reason?: [string, string][];
  sanitizer_status?: string;
  related_findings: RelatedFindingView[];
}

export interface FindingSummary {
  total: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  by_rule: Record<string, number>;
  by_file: Record<string, number>;
}

export interface FilterValues {
  severities: string[];
  categories: string[];
  confidences: string[];
  languages: string[];
  rules: string[];
  statuses: string[];
  verification_statuses: string[];
}

export interface PaginatedFindings {
  scan_root?: string;
  findings: FindingView[];
  total: number;
  page: number;
  per_page: number;
}
