import { FindingLink } from '../components/ui/FindingLink';
import { useCallback, useEffect, useMemo, useRef } from 'react';
import { useLocation } from 'react-router-dom';
import { useViewSearchParams } from '../hooks/useViewSearchParams';
import { findingTitle } from '../utils/findingPresentation';
import './ExplorerPage.css';
import {
  useExplorerSymbols,
  useExplorerFindings,
  useExplorerHotspots,
} from '../api/queries/explorer';
import { findingPath, useFinding } from '../api/queries/findings';
import { useTargets } from '../api/queries/targets';
import { FlowTimeline } from '../components/data-display/FlowTimeline';
import { highlightsForFile } from '../utils/sourceLocation';
import { useDebugFunctions } from '../api/queries/debug';
import { ApiError } from '../api/client';
import { FileTree } from '../components/data-display/FileTree';
import {
  IndexedSymbolButton,
  type LabeledSymbol,
  ReturnInputsPanel,
} from '../components/data-display/IndexedFunction';
import { CodeViewer } from '../components/data-display/CodeViewer';
import { LoadingState } from '../components/ui/LoadingState';
import { usePageTitle } from '../hooks/usePageTitle';
import { EmptyState } from '../components/ui/EmptyState';
import { ExplorerIcon } from '../components/icons/Icons';
import { useFileTree } from '../hooks/useFileTree';
import { FunctionSelector } from './debug/FunctionSelector';
import { CfgAnalysisPanel } from './debug/CfgViewerPage';
import { SsaAnalysisPanel } from './debug/SsaViewerPage';
import { TaintAnalysisPanel } from './debug/TaintViewerPage';
import { SummaryAnalysisPanel } from './debug/SummaryExplorerPage';
import { AbstractInterpAnalysisPanel } from './debug/AbstractInterpPage';
import { SymexAnalysisPanel } from './debug/SymexPage';
import { PointerAnalysisPanel } from './debug/PointerViewerPage';
import { TypeFactsAnalysisPanel } from './debug/TypeFactsPage';
import { AuthAnalysisPanel } from './debug/AuthAnalysisPage';
import type {
  TreeEntry,
  SymbolEntry,
  FindingView,
  ExplorerFinding,
} from '../api/types';

type ExplorerMode = 'tree' | 'symbols' | 'hotspots';
const ANALYSIS_GROUPS = [
  {
    label: 'File analysis',
    views: [
      { id: 'summaries', label: 'Summaries' },
      { id: 'auth', label: 'Authorization' },
    ],
  },
  {
    label: 'Function analysis',
    views: [
      { id: 'cfg', label: 'Control-flow graph (CFG)' },
      { id: 'ssa', label: 'Static single assignment (SSA)' },
      { id: 'taint', label: 'Taint flow' },
      { id: 'abstract-interp', label: 'Abstract interpretation' },
      { id: 'symex', label: 'Symbolic execution' },
      { id: 'pointer', label: 'Pointer analysis' },
      { id: 'type-facts', label: 'Type facts' },
    ],
  },
] as const;

type ExplorerView =
  'code' | (typeof ANALYSIS_GROUPS)[number]['views'][number]['id'];

export function ExplorerPage() {
  usePageTitle('Explorer');
  const [params, updateExplorerParams] = useViewSearchParams();
  const location = useLocation();
  const requestedPanel = params.get('panel');
  const showClosures = params.get('closures') === '1';
  const codeScrollPositionsRef = useRef<Record<string, number>>({});

  const rawView = params.get('view');
  const rawFunction = params.get('function') || null;
  const selectedIndex = params.get('finding');
  const scope = {
    target_id: params.get('target_id') || undefined,
    scan_id: params.get('scan_id') || undefined,
  };
  const { data: targets, isLoading: loadingTargets } = useTargets();
  const activeTarget = targets?.find((target) => target.active);
  const sameTarget = !scope.target_id || activeTarget?.id === scope.target_id;
  const rawFile = sameTarget ? params.get('file') : null;
  const line = Number(params.get('line'));
  const highlightLine =
    sameTarget && Number.isSafeInteger(line) && line > 0 ? line : undefined;
  const currentView: ExplorerView = isExplorerView(rawView) ? rawView : 'code';
  const isCodeView = currentView === 'code';
  const supportsFunction = !isCodeView && currentView !== 'auth';

  useEffect(() => {
    if (rawView !== currentView) {
      updateExplorerParams({ view: currentView }, true);
    }
  }, [currentView, rawView, updateExplorerParams]);

  const { data: indexedSymbols, error: symbolsError } = useExplorerSymbols(
    loadingTargets ? null : rawFile,
    activeTarget?.id,
  );

  const symbolEntries = useMemo(
    () => indexedSymbols && labelSymbols(indexedSymbols),
    [indexedSymbols],
  );

  const closureSymbolCount = useMemo(
    () => symbolEntries?.filter((s) => s.func_kind === 'closure').length ?? 0,
    [symbolEntries],
  );

  const visibleSymbolEntries = useMemo(() => {
    if (!symbolEntries) return symbolEntries;
    return showClosures
      ? symbolEntries
      : symbolEntries.filter((s) => s.func_kind !== 'closure');
  }, [symbolEntries, showClosures]);
  const hasInvalidFile = Boolean(
    rawFile && isPathResolutionError(symbolsError),
  );
  const hasFileLookupError = Boolean(
    rawFile && symbolsError && !hasInvalidFile,
  );
  const { data: fullFinding, isError: findingUnavailable } = useFinding(
    sameTarget ? (selectedIndex ?? '') : '',
    scope,
  );
  const codeHighlights =
    isCodeView && fullFinding && rawFile
      ? highlightsForFile(fullFinding, rawFile)
      : undefined;
  const selectedFile =
    rawFile && (!hasInvalidFile || codeHighlights?.trace) ? rawFile : null;

  const handleFileSelect = useCallback(
    (path: string) => {
      updateExplorerParams({
        file: path,
        function: null,
        symbol: null,
        finding: null,
        target_id: null,
        scan_id: null,
        line: null,
      });
    },
    [updateExplorerParams],
  );

  const {
    rootEntries,
    isLoading: treeLoading,
    isError: treeFailed,
    retryTree,
    failedFolders,
    expandedPaths,
    loadedChildren,
    selectedPath,
    handleToggleExpand,
    handleSelectFile,
  } = useFileTree(selectedFile, handleFileSelect);

  const explorerMode: ExplorerMode =
    requestedPanel === 'hotspots' ||
    (requestedPanel === 'symbols' && selectedFile)
      ? requestedPanel
      : 'tree';
  const setExplorerMode = (mode: ExplorerMode) =>
    updateExplorerParams({ panel: mode === 'tree' ? null : mode });

  const { data: functions, isLoading: functionsLoading } = useDebugFunctions(
    supportsFunction ? selectedFile : null,
  );
  const functionNameCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const fn of functions ?? []) {
      counts.set(fn.name, (counts.get(fn.name) ?? 0) + 1);
    }
    return counts;
  }, [functions]);
  const { data: findings, isError: findingsUnavailable } =
    useExplorerFindings(selectedFile);

  function handleSelectFinding(row: ExplorerFinding) {
    updateExplorerParams({
      finding: String(row.index),
      target_id: row.target_id || null,
      scan_id: row.scan_id || null,
      line: String(row.line),
      symbol: null,
      function: null,
    });
  }

  const handleViewSelect = useCallback(
    (view: ExplorerView) => {
      updateExplorerParams({ view });
    },
    [updateExplorerParams],
  );

  const handleFunctionChange = useCallback(
    (fnName: string | null) => {
      updateExplorerParams({ function: fnName, symbol: null });
    },
    [updateExplorerParams],
  );

  const symbolId = params.get('symbol');
  // Debug views select by bare name. Only reuse that selection in Code
  // when the index identifies one declaration unambiguously.
  const namedMatches =
    rawFunction && !symbolId
      ? symbolEntries?.filter((s) => s.name === rawFunction)
      : undefined;
  const selectedSymbol = symbolId
    ? symbolEntries?.find((s) => s.summary_id === symbolId)
    : namedMatches?.length === 1
      ? namedMatches[0]
      : undefined;

  // The analysis endpoints accept bare names. Reuse an indexed declaration
  // only when both the index and the current file identify one matching body.
  const ambiguousSymbol =
    symbolId &&
    selectedSymbol &&
    symbolEntries?.some(
      (s) => s.name === selectedSymbol.name && s.summary_id !== symbolId,
    );
  const requestedFunction = rawFunction ?? selectedSymbol?.name;
  const selectedFunction =
    requestedFunction &&
    !ambiguousSymbol &&
    functionNameCounts.get(requestedFunction) === 1
      ? requestedFunction
      : null;
  const unresolvedFunction =
    supportsFunction && functions && requestedFunction && !selectedFunction;

  function handleSymbolSelect(symbol: SymbolEntry) {
    const selected =
      isCodeView && selectedSymbol?.summary_id === symbol.summary_id;
    updateExplorerParams({
      view: 'code',
      symbol: selected ? null : symbol.summary_id,
      function: null,
      finding: null,
      line: !selected && symbol.line ? String(symbol.line) : null,
      scan_id: null,
      target_id: activeTarget?.id ?? null,
    });
  }

  const selectedEntry = findEntry(rootEntries, loadedChildren, selectedFile);
  const language = selectedEntry?.language || '';
  const hotspots = useExplorerHotspots(
    explorerMode === 'hotspots' && !loadingTargets,
    activeTarget?.id,
  );

  const evidence = fullFinding?.evidence;
  const flowSteps = evidence?.flow_steps;
  const hasFlow = flowSteps && flowSteps.length > 0;
  const hasStateEvidence =
    fullFinding?.rule_id.startsWith('state-') && evidence?.state;

  const showInspector =
    isCodeView &&
    Boolean(
      fullFinding ||
      (sameTarget && selectedIndex) ||
      (selectedFile && (symbolId || rawFunction || findings?.length)),
    );

  return (
    <div className={`explorer-page${isCodeView ? ' explorer-page-code' : ''}`}>
      <div className="explorer-left">
        <div className="explorer-left-header">
          <div
            className="explorer-mode-toggle"
            role="group"
            aria-label="Browse project"
          >
            {(['tree', 'symbols', 'hotspots'] as const).map((mode) => (
              <button
                key={mode}
                type="button"
                aria-pressed={explorerMode === mode}
                disabled={mode === 'symbols' && !selectedFile}
                className={`mode-btn${explorerMode === mode ? ' active' : ''}`}
                onClick={() => setExplorerMode(mode)}
              >
                {mode === 'tree'
                  ? 'Files'
                  : mode === 'symbols'
                    ? 'Symbols'
                    : 'Hotspots'}
              </button>
            ))}
          </div>
        </div>
        <div className="explorer-left-body">
          {explorerMode === 'tree' && (
            <>
              {treeLoading && <LoadingState message="Loading files..." />}
              {treeFailed && (
                <div className="explorer-tree-status" role="alert">
                  Could not load files.
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={retryTree}
                  >
                    Retry
                  </button>
                </div>
              )}
              {rootEntries && (
                <FileTree
                  entries={rootEntries}
                  expandedPaths={expandedPaths}
                  selectedPath={selectedPath}
                  onToggleExpand={handleToggleExpand}
                  onSelectFile={handleSelectFile}
                  loadedChildren={loadedChildren}
                  failedFolders={failedFolders}
                />
              )}
            </>
          )}

          {explorerMode === 'symbols' && selectedFile && (
            <div className="explorer-symbol-list">
              {!symbolEntries && (
                <div className="explorer-hint" role="status">
                  {symbolsError
                    ? 'Could not load indexed symbols.'
                    : 'Loading symbols…'}
                </div>
              )}
              {symbolEntries && symbolEntries.length === 0 && (
                <div className="explorer-hint">No indexed symbols</div>
              )}
              {closureSymbolCount > 0 && (
                <label className="explorer-symbol-toggle">
                  <input
                    type="checkbox"
                    checked={showClosures}
                    onChange={(e) =>
                      updateExplorerParams({
                        closures: e.target.checked ? '1' : null,
                      })
                    }
                  />
                  <span>
                    Show {closureSymbolCount} anonymous closure
                    {closureSymbolCount === 1 ? '' : 's'}
                  </span>
                </label>
              )}
              {visibleSymbolEntries?.map((sym, index) => (
                <IndexedSymbolButton
                  key={sym.summary_id ?? index}
                  symbol={sym}
                  selected={
                    !!selectedSymbol &&
                    selectedSymbol.summary_id === sym.summary_id
                  }
                  onSelect={handleSymbolSelect}
                />
              ))}
            </div>
          )}

          {explorerMode === 'hotspots' && (
            <div className="explorer-hotspot-list">
              {hotspots.isLoading && (
                <LoadingState message="Loading hotspots…" />
              )}
              {hotspots.isError && (
                <div className="explorer-hint" role="alert">
                  Couldn’t load hotspots.{' '}
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => hotspots.refetch()}
                  >
                    Retry
                  </button>
                </div>
              )}
              {hotspots.data?.length === 0 && (
                <div className="explorer-hint">No files with findings</div>
              )}
              {hotspots.data?.map((entry) => (
                <button
                  type="button"
                  key={entry.path}
                  className={`hotspot-item${selectedFile === entry.path ? ' selected' : ''}`}
                  aria-current={
                    selectedFile === entry.path ? 'true' : undefined
                  }
                  onClick={() => handleSelectFile(entry.path)}
                >
                  <span className="hotspot-name" title={entry.path}>
                    {entry.path}
                  </span>
                  <span className="hotspot-count">
                    <span
                      className={`badge badge-sev badge-sev-${entry.severity_max?.toLowerCase()}`}
                      aria-label={`${entry.finding_count} finding${entry.finding_count === 1 ? '' : 's'}, highest severity ${entry.severity_max}`}
                    >
                      {entry.finding_count}
                    </span>
                  </span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      <div
        className={`explorer-workspace${showInspector ? ' explorer-workspace-with-inspector' : ''}`}
      >
        <div className="explorer-file-header">
          {selectedFile && (
            <div className="explorer-file-header-top">
              <div className="explorer-file-header-copy">
                <span className="explorer-file-path" title={selectedFile}>
                  {selectedFile}
                </span>
                {isCodeView && !selectedIndex && findings?.length === 0 && (
                  <span className="explorer-file-status">No findings</span>
                )}
                {isCodeView && findingsUnavailable && (
                  <span className="explorer-file-status" role="status">
                    Findings unavailable
                  </span>
                )}
              </div>
              <div className="explorer-analysis-controls">
                {!isCodeView && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => handleViewSelect('code')}
                  >
                    View code
                  </button>
                )}
                <select
                  className="explorer-analysis-select"
                  aria-label="Analysis"
                  value={isCodeView ? '' : currentView}
                  onChange={(event) =>
                    handleViewSelect(event.target.value as ExplorerView)
                  }
                >
                  <option value="" disabled hidden>
                    Analysis…
                  </option>
                  {ANALYSIS_GROUPS.map((group) => (
                    <optgroup key={group.label} label={group.label}>
                      {group.views.map((view) => (
                        <option key={view.id} value={view.id}>
                          {view.label}
                        </option>
                      ))}
                    </optgroup>
                  ))}
                </select>
              </div>
            </div>
          )}
          {!sameTarget && !loadingTargets && selectedIndex && (
            <div className="explorer-inline-notice">
              This trace belongs to another project.{' '}
              <FindingLink to={findingPath(selectedIndex, scope)}>
                Open finding
              </FindingLink>
            </div>
          )}
          {hasInvalidFile && rawFile && (
            <div className="explorer-inline-notice">
              The requested file <code>{rawFile}</code> could not be found.
            </div>
          )}
          {hasFileLookupError && (
            <div className="explorer-inline-notice explorer-inline-notice-warning">
              Explorer could not validate the selected file right now.
            </div>
          )}
        </div>

        <div className="explorer-main-shell">
          <div className="explorer-main-body">
            {!selectedFile ? (
              (explorerMode === 'tree'
                ? !!rootEntries
                : !!hotspots.data?.length) && (
                <EmptyState icon={<ExplorerIcon size={48} />}>
                  <p>
                    {explorerMode === 'tree' && rootEntries?.length === 0
                      ? 'No files to browse.'
                      : 'Select a file.'}
                  </p>
                </EmptyState>
              )
            ) : isCodeView ? (
              <CodeViewer
                filePath={selectedFile}
                findings={
                  selectedIndex && !fullFinding
                    ? undefined
                    : findings || undefined
                }
                highlights={codeHighlights}
                highlightLine={
                  selectedIndex && !fullFinding ? undefined : highlightLine
                }
                scrollRequestKey={location.key}
                targetId={activeTarget?.id}
                language={language}
                initialScrollTop={codeScrollPositionsRef.current[selectedFile]}
                onScrollPositionChange={(scrollTop) => {
                  codeScrollPositionsRef.current[selectedFile] = scrollTop;
                }}
              />
            ) : (
              <>
                {supportsFunction && !!functions?.length && (
                  <FunctionSelector
                    functions={functions}
                    functionNameCounts={functionNameCounts}
                    selectedFunction={selectedFunction}
                    onFunctionChange={handleFunctionChange}
                    allowAll={currentView === 'summaries'}
                  />
                )}
                {unresolvedFunction && (
                  <div className="explorer-inline-notice" role="status">
                    {ambiguousSymbol ||
                    functionNameCounts.has(requestedFunction)
                      ? `“${requestedFunction}” matches multiple declarations. Function analysis requires a unique name.`
                      : `“${requestedFunction}” was not found in this file.`}
                  </div>
                )}
                <div className="explorer-analysis-results">
                  {renderAnalysisContent({
                    currentView,
                    selectedFile,
                    selectedFunction,
                    functions,
                    functionsLoading,
                    functionRequested: Boolean(rawFunction || symbolId),
                  })}
                </div>
              </>
            )}
          </div>
        </div>

        {showInspector && (
          <aside className="explorer-right" aria-label="File details">
            {selectedFile && selectedSymbol?.summary_id && (
              <ReturnInputsPanel
                path={selectedFile}
                targetId={activeTarget?.id}
                symbol={selectedSymbol}
              />
            )}
            {selectedFile &&
              symbolEntries &&
              (symbolId || rawFunction) &&
              !selectedSymbol && (
                <div className="explorer-right-section explorer-hint">
                  {namedMatches?.length
                    ? `Multiple declarations match ${rawFunction}. Choose one in Symbols.`
                    : 'This symbol is absent from the current index.'}
                </div>
              )}
            {fullFinding && (
              <div className="explorer-right-section explorer-selected-finding">
                <h3>{findingTitle(fullFinding)}</h3>
                <FindingLink to={findingPath(fullFinding.index, fullFinding)}>
                  View finding
                </FindingLink>
              </div>
            )}
            {sameTarget && selectedIndex && !fullFinding && (
              <div
                className="explorer-right-section explorer-hint"
                role="status"
              >
                {findingUnavailable
                  ? 'Could not load the selected finding.'
                  : 'Loading finding…'}
              </div>
            )}
            {hasFlow && (
              <div className="explorer-right-section">
                <h3>Taint Flow</h3>
                <FlowTimeline
                  steps={flowSteps}
                  scanRoot={fullFinding?.scan_root}
                  compact
                  onOpenLocation={({ path, line }) =>
                    updateExplorerParams({
                      file: path,
                      line: String(line),
                      function: null,
                      symbol: null,
                    })
                  }
                />
              </div>
            )}

            {hasStateEvidence && fullFinding && (
              <ExplorerStateDetail finding={fullFinding} />
            )}
            {selectedFile && !!findings?.length && (
              <section
                className="explorer-right-section explorer-file-findings"
                aria-labelledby="explorer-findings-heading"
              >
                <h3 id="explorer-findings-heading">
                  Findings <span>{findings.length}</span>
                </h3>
                <div className="explorer-findings-list">
                  {findings.map((finding) => {
                    const active =
                      sameTarget &&
                      selectedIndex === String(finding.index) &&
                      scope.scan_id === finding.scan_id;
                    return (
                      <button
                        type="button"
                        key={finding.index}
                        aria-pressed={active}
                        className={`explorer-finding-item${active ? ' active' : ''}`}
                        onClick={() => handleSelectFinding(finding)}
                      >
                        <span className="explorer-finding-title">
                          {findingTitle(finding)}
                        </span>
                        <span className="explorer-finding-meta">
                          <span
                            className={`badge badge-sev badge-sev-${finding.severity.toLowerCase()}`}
                          >
                            {finding.severity}
                          </span>
                          <span>Line {finding.line}</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </section>
            )}
          </aside>
        )}
      </div>
    </div>
  );
}

function labelSymbols(symbols: SymbolEntry[]): LabeledSymbol[] {
  const groups = new Map<string, LabeledSymbol[]>();
  const entries = symbols.map((symbol) => {
    const owner = symbol.container ? symbol.container + '::' : '';
    const arity = symbol.arity == null ? '' : `(${symbol.arity})`;
    const kind =
      symbol.func_kind === 'getter'
        ? 'get '
        : symbol.func_kind === 'setter'
          ? 'set '
          : '';
    const closure =
      symbol.func_kind === 'closure' && !symbol.name.startsWith('<anon')
        ? ' · closure'
        : '';
    const label = kind + owner + symbol.name + arity + closure;
    const entry = { ...symbol, label };
    const group = groups.get(label);
    if (group) group.push(entry);
    else groups.set(label, [entry]);
    return entry;
  });
  // Declarations can still collide within an owner and arity. Their index
  // order includes structural kind and discriminator; row IDs select them.
  for (const [label, group] of groups) {
    if (group.length > 1) {
      group.forEach((entry, i) => {
        entry.label = `${label} · ${i + 1} of ${group.length}`;
      });
    }
  }
  return entries;
}

function renderAnalysisContent({
  currentView,
  selectedFile,
  selectedFunction,
  functions,
  functionsLoading,
  functionRequested,
}: {
  currentView: ExplorerView;
  selectedFile: string;
  selectedFunction: string | null;
  functions: Array<{ name: string }> | undefined;
  functionsLoading: boolean;
  functionRequested: boolean;
}) {
  if (currentView === 'summaries') {
    if (functionRequested && functionsLoading) {
      return <LoadingState message="Loading functions..." />;
    }
    return (
      <div className="explorer-analysis-content">
        <SummaryAnalysisPanel
          file={selectedFile}
          functionName={selectedFunction}
          scope="file"
        />
      </div>
    );
  }

  if (currentView === 'auth') {
    return (
      <div className="explorer-analysis-content">
        <AuthAnalysisPanel file={selectedFile} />
      </div>
    );
  }

  if (functionsLoading) {
    return <LoadingState message="Loading functions..." />;
  }

  if (!functions) {
    return <EmptyState message="Could not load functions for this file." />;
  }

  if (functions.length === 0) {
    return <EmptyState message="No functions found in this file." />;
  }

  if (!selectedFunction) {
    return <EmptyState message="Select a function above." />;
  }

  switch (currentView) {
    case 'cfg':
      return (
        <CfgAnalysisPanel file={selectedFile} functionName={selectedFunction} />
      );
    case 'ssa':
      return (
        <div className="explorer-analysis-content">
          <SsaAnalysisPanel
            file={selectedFile}
            functionName={selectedFunction}
          />
        </div>
      );
    case 'taint':
      return (
        <div className="explorer-analysis-content">
          <TaintAnalysisPanel
            file={selectedFile}
            functionName={selectedFunction}
          />
        </div>
      );
    case 'abstract-interp':
      return (
        <div className="explorer-analysis-content">
          <AbstractInterpAnalysisPanel
            file={selectedFile}
            functionName={selectedFunction}
          />
        </div>
      );
    case 'symex':
      return (
        <div className="explorer-analysis-content">
          <SymexAnalysisPanel
            file={selectedFile}
            functionName={selectedFunction}
          />
        </div>
      );
    case 'pointer':
      return (
        <div className="explorer-analysis-content">
          <PointerAnalysisPanel
            file={selectedFile}
            functionName={selectedFunction}
          />
        </div>
      );
    case 'type-facts':
      return (
        <div className="explorer-analysis-content">
          <TypeFactsAnalysisPanel
            file={selectedFile}
            functionName={selectedFunction}
          />
        </div>
      );
    case 'code':
      return null;
  }
}

const STATE_REMEDIATION_HINTS: Record<string, string> = {
  'state-use-after-close':
    'Ensure the resource is not accessed after calling close/free.',
  'state-double-close':
    'Remove the duplicate close call, or guard with a null/closed check.',
  'state-resource-leak':
    'Add a close/free call before the function exits, or use defer/with/try-with-resources/RAII.',
  'state-resource-leak-possible':
    'Ensure the resource is closed on all code paths, including error/early-return paths.',
  'state-unauthed-access':
    'Add an authentication check before this operation, or move it behind auth middleware.',
};

function ExplorerStateDetail({ finding }: { finding: FindingView }) {
  const state = finding.evidence?.state;
  if (!state) {
    return null;
  }

  const isAuth = state.machine === 'auth';
  const machineLabel = isAuth ? 'Authentication State' : 'Resource Lifecycle';
  const hint = STATE_REMEDIATION_HINTS[finding.rule_id];
  const acquireLocation =
    finding.rule_id.includes('leak') && finding.evidence?.sink
      ? `L${finding.evidence.sink.line}:${finding.evidence.sink.col}`
      : null;

  return (
    <div className="explorer-right-section">
      <h3>State Analysis</h3>
      <div className="state-transition-card">
        <div className="state-machine-label">{machineLabel}</div>
        {state.subject && (
          <div className="state-subject">
            <span className="state-subject-label">Variable:</span>
            <code className="state-subject-name">{state.subject}</code>
          </div>
        )}
        <div className="state-transition-visual">
          <span className="state-from">{state.from_state}</span>
          <span className="state-arrow">&rarr;</span>
          <span className="state-to">{state.to_state}</span>
        </div>
        {acquireLocation && (
          <div className="state-acquire-location">
            Acquired at: {acquireLocation}
          </div>
        )}
      </div>
      {hint && (
        <div className="state-remediation">
          <div className="state-remediation-label">Remediation</div>
          {hint}
        </div>
      )}
    </div>
  );
}

function findEntry(
  rootEntries: TreeEntry[] | undefined,
  loadedChildren: Map<string, TreeEntry[]>,
  path: string | null,
): TreeEntry | undefined {
  if (!path) {
    return undefined;
  }

  if (rootEntries) {
    const found = rootEntries.find((entry) => entry.path === path);
    if (found) {
      return found;
    }
  }

  for (const children of loadedChildren.values()) {
    const found = children.find((entry) => entry.path === path);
    if (found) {
      return found;
    }
  }

  return undefined;
}

function isExplorerView(value: string | null): value is ExplorerView {
  return (
    value === 'code' ||
    ANALYSIS_GROUPS.some((group) =>
      group.views.some((view) => view.id === value),
    )
  );
}

function isPathResolutionError(error: unknown): boolean {
  return (
    error instanceof ApiError && (error.status === 403 || error.status === 404)
  );
}
