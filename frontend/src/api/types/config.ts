import type { RelatedFindingView } from './findings';

export interface RuleListItem {
  required_setting?: string;
  id: string;
  title: string;
  language: string;
  kind: string;
  cap: string;
  matchers: string[];
  enabled: boolean;
  is_custom: boolean;
  is_gated: boolean;
  is_class: boolean;
  case_sensitive: boolean;
  finding_count: number;
  suppression_rate: number;
}

export interface RuleDetailView extends RuleListItem {
  example_findings: RelatedFindingView[];
}

// Config types
export interface RuleView {
  lang: string;
  matchers: string[];
  kind: string;
  cap: string;
}

export interface TerminatorView {
  lang: string;
  name: string;
}

export interface LabelEntryView {
  lang: string;
  matchers: string[];
  cap: string;
  case_sensitive: boolean;
  is_builtin: boolean;
}

export interface ProfileView {
  name: string;
  is_builtin: boolean;
  settings: Record<string, unknown>;
}
