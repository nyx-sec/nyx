export interface FunctionInfo {
  name: string;
  namespace: string;
  /// Enclosing container (class / impl / module / outer function).
  container: string;
  /// Structural FuncKind slug: `"fn"` | `"method"` | `"closure"` | etc.
  func_kind: string;
  param_count: number;
  line: number;
  source_caps: string[];
  sanitizer_caps: string[];
  sink_caps: string[];
}

// CFG
export interface CfgNodeView {
  id: number;
  kind: string;
  span: [number, number];
  line: number;
  defines?: string;
  uses: string[];
  callee?: string;
  labels: string[];
  condition_text?: string;
  enclosing_func?: string;
}

export interface CfgEdgeView {
  source: number;
  target: number;
  kind: string;
}

export interface CfgGraphView {
  nodes: CfgNodeView[];
  edges: CfgEdgeView[];
  entry: number;
}

// SSA
export interface SsaInstView {
  value: number;
  op: string;
  operands: string[];
  var_name?: string;
  span: [number, number];
  line: number;
}

export interface SsaBlockView {
  id: number;
  phis: SsaInstView[];
  body: SsaInstView[];
  terminator: string;
  preds: number[];
  succs: number[];
}

export interface SsaBodyView {
  blocks: SsaBlockView[];
  entry: number;
  num_values: number;
}

// Taint
export interface TaintValueView {
  ssa_value: number;
  var_name?: string;
  caps: string[];
  uses_summary: boolean;
}

export interface TaintBlockStateView {
  block_id: number;
  values: TaintValueView[];
  validated_must: number;
  validated_may: number;
}

export interface TaintEventView {
  sink_node: number;
  sink_caps: string[];
  tainted_values: TaintValueView[];
  all_validated: boolean;
  uses_summary: boolean;
}

export interface TaintAnalysisView {
  block_states: TaintBlockStateView[];
  events: TaintEventView[];
}

// Abstract Interpretation
export interface AbstractValueView {
  ssa_value: number;
  var_name?: string;
  interval_lo?: number;
  interval_hi?: number;
  string_prefix?: string;
  string_suffix?: string;
  known_zero: number;
  known_one: number;
}

export interface AbstractBlockView {
  block_id: number;
  values: AbstractValueView[];
}

export interface TypeFactView {
  ssa_value: number;
  var_name?: string;
  type_kind: string;
  nullable: boolean;
}

export interface ConstValueViewEntry {
  ssa_value: number;
  var_name?: string;
  value: string;
}

export interface AbstractInterpView {
  blocks: AbstractBlockView[];
  type_facts: TypeFactView[];
  const_values: ConstValueViewEntry[];
}

// Symbolic Execution
export interface SymexValueView {
  ssa_value: number;
  var_name?: string;
  expression: string;
}

export interface PathConstraintView {
  block: number;
  condition: string;
  polarity: boolean;
}

export interface SymexView {
  values: SymexValueView[];
  path_constraints: PathConstraintView[];
  tainted_roots: number[];
}

// Call Graph
export interface CallGraphNodeView {
  id: number;
  name: string;
  file: string;
  lang: string;
  namespace: string;
  arity?: number;
}

export interface CallGraphEdgeView {
  source: number;
  target: number;
  call_site: string;
}

export interface CallGraphView {
  nodes: CallGraphNodeView[];
  edges: CallGraphEdgeView[];
  sccs: number[][];
  unresolved_count: number;
  ambiguous_count: number;
}

// Summaries
export interface ParamReturnView {
  param_index: number;
  transform: string;
}

export interface ParamSinkView {
  param_index: number;
  sink_caps: string[];
}

export interface SsaSummaryView {
  param_to_return: ParamReturnView[];
  param_to_sink: ParamSinkView[];
  source_caps: string[];
}

export interface FuncSummaryView {
  name: string;
  file_path: string;
  lang: string;
  namespace: string;
  /// Enclosing container (class / impl / module / outer function).
  container: string;
  /// Structural FuncKind slug: `"fn"` | `"method"` | `"closure"` | etc.
  func_kind: string;
  arity?: number;
  param_count: number;
  source_caps: string[];
  sanitizer_caps: string[];
  sink_caps: string[];
  propagates_taint: boolean;
  propagating_params: number[];
  tainted_sink_params: number[];
  callees: string[];
  ssa_summary?: SsaSummaryView;
}

// ── Pointer (field-sensitive Steensgaard) ─────────────────────────────────
export interface PointerLocationView {
  id: number;
  kind: 'Top' | 'Alloc' | 'Param' | 'SelfParam' | 'Field';
  display: string;
  parent?: number;
  field?: string;
}

export interface PointerValueView {
  ssa_value: number;
  var_name?: string;
  points_to: number[];
  is_top: boolean;
}

export interface PointerFieldEntryView {
  /// `null` means the implicit receiver.
  param_index: number | null;
  field: string;
}

export interface PointerView {
  locations: PointerLocationView[];
  values: PointerValueView[];
  field_reads: PointerFieldEntryView[];
  field_writes: PointerFieldEntryView[];
  location_count: number;
}

// ── Type Facts (standalone) ────────────────────────────────────────────────
export interface DtoFieldView {
  name: string;
  kind: string;
}

export interface DtoFactView {
  class_name: string;
  fields: DtoFieldView[];
}

export interface TypeFactDetailView {
  ssa_value: number;
  var_name?: string;
  line: number;
  kind: string;
  nullable: boolean;
  container?: string;
  dto?: DtoFactView;
}

export interface TypeFactsView {
  facts: TypeFactDetailView[];
  total_values: number;
  unknown_count: number;
}

// ── Auth Analysis ──────────────────────────────────────────────────────────
export interface AuthValueRefView {
  source_kind: string;
  name: string;
  base?: string;
  field?: string;
  index?: string;
  line: number;
}

export interface AuthCheckView {
  kind: string;
  callee: string;
  line: number;
  subjects: AuthValueRefView[];
  args: string[];
  condition_text?: string;
}

export interface AuthOperationView {
  kind: string;
  sink_class?: string;
  callee: string;
  line: number;
  text: string;
  subjects: AuthValueRefView[];
}

export interface AuthCallSiteView {
  name: string;
  line: number;
  args: string[];
}

export interface AuthUnitView {
  kind: string;
  name?: string;
  line: number;
  params: string[];
  auth_checks: AuthCheckView[];
  operations: AuthOperationView[];
  call_sites: AuthCallSiteView[];
  self_actor_vars: string[];
  typed_bounded_vars: string[];
  authorized_sql_vars: string[];
  const_bound_vars: string[];
}

export interface AuthRouteView {
  framework: string;
  method: string;
  path: string;
  middleware: string[];
  handler_params: string[];
  line: number;
  unit_idx: number;
}

export interface AuthAnalysisView {
  routes: AuthRouteView[];
  units: AuthUnitView[];
  enabled: boolean;
}
