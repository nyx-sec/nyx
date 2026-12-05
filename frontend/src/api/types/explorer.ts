import type { FileVersion, FindingScope } from './findings';

export interface FileResponse extends FileVersion {
  path: string;
  language?: string;
  lines: { number: number; content: string }[];
  total_lines: number;
}

// Explorer types
export interface TreeEntry {
  name: string;
  entry_type: 'file' | 'dir';
  path: string;
  language?: string;
  finding_count: number;
  severity_max?: string;
}

export interface SymbolEntry {
  summary_id: string;
  disambig?: number | null;
  name: string;
  /// Legacy display kind (`"function"` | `"method"`) used by existing
  /// CSS classes.  Prefer `func_kind` for new logic.
  kind: string;
  /// Structural FuncKind slug: `"fn"` | `"method"` | `"closure"` |
  /// `"ctor"` | `"getter"` | `"setter"` | `"toplevel"`.
  func_kind: string;
  /// Enclosing container (class / impl / module / outer function).
  /// Empty for free top-level functions.
  container: string;
  line?: number;
  finding_count: number;
  namespace?: string;
  arity?: number;
}

export interface ReturnInputs {
  inputs: Array<
    | { kind: 'receiver' }
    | { kind: 'parameter'; index: number; name?: string | null }
  >;
}

export interface ExplorerFinding extends FindingScope {
  index: number;
  line: number;
  col: number;
  severity: string;
  rule_id: string;
  category: string;
  message?: string;
  confidence?: string;
}
