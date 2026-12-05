import type { FindingView } from './findings';

export interface TriageEntry {
  fingerprint: string;
  state: string;
  note: string;
  updated_at: string;
  finding?: FindingView;
}

export interface PaginatedTriage {
  entries: TriageEntry[];
  total: number;
  page: number;
  per_page: number;
}

export interface AuditEntry {
  id: number;
  fingerprint: string;
  action: string;
  previous_state: string;
  new_state: string;
  note: string;
  timestamp: string;
}

export interface PaginatedAudit {
  entries: AuditEntry[];
  total: number;
  page: number;
  per_page: number;
}

export interface SuppressionRule {
  id: number;
  suppress_by: string;
  match_value: string;
  state: string;
  note: string;
  created_at: string;
}

export interface SyncStatus {
  file_path: string;
  file_exists: boolean;
  sync_enabled: boolean;
  decisions: number;
  suppression_rules: number;
}
