import type { FindingView, VerdictDiffEntry } from './findings';

export interface TimingBreakdown {
  walk_ms: number;
  pass1_ms: number;
  call_graph_ms: number;
  pass2_ms: number;
  post_process_ms: number;
  dynamic_verify_ms?: number;
}

export interface ScanMetricsSnapshot {
  cfg_nodes: number;
  call_edges: number;
  functions_analyzed: number;
  summaries_reused: number;
  unresolved_calls: number;
  pass2_units_reused?: number;
  pass2_units_analyzed?: number;
}

export interface ScanView {
  id: string;
  status: string;
  scan_root: string;
  started_at?: string;
  finished_at?: string;
  duration_secs?: number;
  finding_count?: number;
  error?: string;
  engine_version?: string;
  languages?: string[];
  files_scanned?: number;
  timing?: TimingBreakdown;
  metrics?: ScanMetricsSnapshot;
}

export interface TargetView {
  id: string;
  name: string;
  path: string;
  db_path: string;
  last_seen_at: string;
  last_scan_at?: string;
  active: boolean;
  exists: boolean;
}

// Scan Comparison types
export interface CompareScanInfo {
  id: string;
  status?: string;
  started_at?: string;
  finding_count: number;
}

export interface CompareSummary {
  new_count: number;
  fixed_count: number;
  changed_count: number;
  unchanged_count: number;
  severity_delta: Record<string, number>;
}

export interface ComparedFinding extends FindingView {
  trace_baseline_index?: number;
}

export interface FieldChange {
  field: string;
  old_value: string;
  new_value: string;
}

export interface ChangedFinding extends ComparedFinding {
  changes: FieldChange[];
  trace_changed?: boolean;
}

export interface CompareResponse {
  scan_root?: string;
  left_scan: CompareScanInfo;
  right_scan: CompareScanInfo;
  summary: CompareSummary;
  new_findings: ComparedFinding[];
  fixed_findings: ComparedFinding[];
  changed_findings: ChangedFinding[];
  unchanged_findings: ComparedFinding[];
  /** Verdict-level diff (M6.5). Present when findings carry stable_hash values. */
  verdict_diff?: VerdictDiffEntry[];
}

export interface ScanLogEntry {
  timestamp: string;
  level: string;
  message: string;
  file_path?: string;
  detail?: string;
}
