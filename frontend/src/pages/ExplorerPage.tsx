import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useLocation, useSearchParams } from 'react-router-dom';
import {
  useExplorerSymbols,
  useExplorerFindings,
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
type ExplorerView =
  | 'code'
  | 'cfg'
  | 'ssa'
  | 'taint'
  | 'summaries'
  | 'abstract-interp'
  | 'symex'
  | 'pointer'
  | 'type-facts'
  | 'auth';

const VIEW_CONFIG: Array<{
  id: ExplorerView;
  label: string;
  requiresFunction?: boolean;
  supportsFunction?: boolean;
}> = [
  { id: 'code', label: 'Code' },
  { id: 'cfg', label: 'CFG', requiresFunction: true, supportsFunction: true },
  { id: 'ssa', label: 'SSA', requiresFunction: true, supportsFunction: true },
  {
    id: 'taint',
    label: 'Taint',
    requiresFunction: true,
    supportsFunction: true,
  },
  { id: 'summaries', label: 'Summaries', supportsFunction: true },
  {
    id: 'abstract-interp',
    label: 'Abstract Interp',
    requiresFunction: true,
    supportsFunction: true,
  },
  {
    id: 'symex',
    label: 'Symex',
    requiresFunction: true,
    supportsFunction: true,
  },
  {
    id: 'pointer',
    label: 'Pointer',
    requiresFunction: true,
    supportsFunction: true,
  },
  {
    id: 'type-facts',
    label: 'Type Facts',
    requiresFunction: true,
    supportsFunction: true,
  },
  { id: 'auth', label: 'Auth' },
];

const VIEW_CONFIG_BY_ID = new Map(VIEW_CONFIG.map((view) => [view.id, view]));

export function ExplorerPage() {
  usePageTitle('Explorer');
  const [params, setParams] = useSearchParams();
  const location = useLocation();
  const [explorerMode, setExplorerMode] = useState<ExplorerMode>('tree');
  const [showClosures, setShowClosures] = useState(false);
  const [invalidFunctionNotice, setInvalidFunctionNotice] = useState<
    string | null
  >(null);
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
  const currentViewConfig = VIEW_CONFIG_BY_ID.get(currentView)!;
  const isCodeView = currentView === 'code';

  const updateExplorerParams = useCallback(
    (
      updates: Partial<
        Record<
          | 'file'
          | 'view'
          | 'function'
          | 'symbol'
          | 'line'
          | 'finding'
          | 'target_id'
          | 'scan_id',
          string | null
        >
      >,
      replace = false,
    ) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [key, value] of Object.entries(updates)) {
            if (value) {
              next.set(key, value);
            } else {
              next.delete(key);
            }
          }
          return next;
        },
        { replace },
      );
    },
    [setParams],
  );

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
  const selectedFile = rawFile && !hasInvalidFile ? rawFile : null;

  const handleFileSelect = useCallback(
    (path: string) => {
      setInvalidFunctionNotice(null);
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
    expandedPaths,
    loadedChildren,
    selectedPath,
    handleToggleExpand,
    handleSelectFile,
  } = useFileTree(selectedFile, handleFileSelect);

  const { data: functions, isLoading: functionsLoading } = useDebugFunctions(
    currentViewConfig.supportsFunction ? selectedFile : null,
  );
  const selectedFunction =
    rawFunction && functions?.some((fn) => fn.name === rawFunction)
      ? rawFunction
      : null;

  useEffect(() => {
    if (!rawFunction || isCodeView) {
      return;
    }

    if (!selectedFile) {
      setInvalidFunctionNotice(
        `Function "${rawFunction}" was cleared because no valid file is selected.`,
      );
      updateExplorerParams({ function: null }, true);
      return;
    }

    if (!functions) {
      return;
    }

    if (!functions.some((fn) => fn.name === rawFunction)) {
      setInvalidFunctionNotice(
        `Function "${rawFunction}" was not found in ${selectedFile}.`,
      );
      updateExplorerParams({ function: null }, true);
    }
  }, [functions, isCodeView, rawFunction, selectedFile, updateExplorerParams]);

  const { data: findings } = useExplorerFindings(selectedFile);
  const { data: fullFinding } = useFinding(
    sameTarget ? (selectedIndex ?? '') : '',
    scope,
  );

  function handleSelectFinding(row: ExplorerFinding) {
    updateExplorerParams({
      finding: String(row.index),
      target_id: row.target_id || null,
      scan_id: row.scan_id || null,
      line: String(row.line),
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
      setInvalidFunctionNotice(null);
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

  function handleSymbolSelect(symbol: SymbolEntry) {
    setInvalidFunctionNotice(null);
    updateExplorerParams({
      view: 'code',
      symbol:
        isCodeView && selectedSymbol?.summary_id === symbol.summary_id
          ? null
          : symbol.summary_id,
      function: null,
      target_id: activeTarget?.id ?? null,
    });
  }

  const selectedEntry = findEntry(rootEntries, loadedChildren, selectedFile);
  const language = selectedEntry?.language || '';
  const hotspotFiles = useMemo(
    () => buildHotspotList(rootEntries, loadedChildren),
    [loadedChildren, rootEntries],
  );

  const sevBreakdown = findings
    ? findings.reduce(
        (acc, finding) => {
          const key = finding.severity.toUpperCase();
          acc[key] = (acc[key] || 0) + 1;
          return acc;
        },
        {} as Record<string, number>,
      )
    : {};

  const evidence = fullFinding?.evidence;
  const flowSteps = evidence?.flow_steps;
  const hasFlow = flowSteps && flowSteps.length > 0;
  const hasStateEvidence =
    fullFinding?.rule_id.startsWith('state-') && evidence?.state;

  const codeHighlights =
    fullFinding && selectedFile
      ? highlightsForFile(fullFinding, selectedFile)
      : undefined;

  const analysisContent = renderAnalysisContent({
    currentView,
    currentViewLabel: currentViewConfig.label,
    selectedFile,
    selectedFunction,
    functions,
    functionsLoading,
    onBrowseFiles: () => handleViewSelect('code'),
  });

  return (
    <div
      className={`explorer-page ${isCodeView ? 'explorer-page-code' : 'explorer-page-analysis'}`}
    >
      <div className="explorer-left">
        <div className="explorer-left-header">
          <div className="explorer-mode-toggle">
            {(['tree', 'symbols', 'hotspots'] as ExplorerMode[]).map((mode) => (
              <button
                key={mode}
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
              {rootEntries && (
                <FileTree
                  entries={rootEntries}
                  expandedPaths={expandedPaths}
                  selectedPath={selectedPath}
                  onToggleExpand={handleToggleExpand}
                  onSelectFile={handleSelectFile}
                  loadedChildren={loadedChildren}
                />
              )}
            </>
          )}

          {explorerMode === 'symbols' && (
            <div className="explorer-symbol-list">
              {!selectedFile && (
                <div className="explorer-hint">
                  Select a file to view symbols
                </div>
              )}
              {selectedFile && symbolEntries && symbolEntries.length === 0 && (
                <div className="explorer-hint">No indexed symbols</div>
              )}
              {selectedFile && closureSymbolCount > 0 && (
                <label className="explorer-symbol-toggle">
                  <input
                    type="checkbox"
                    checked={showClosures}
                    onChange={(e) => setShowClosures(e.target.checked)}
                  />
                  <span>
                    Show {closureSymbolCount} anonymous closure
                    {closureSymbolCount === 1 ? '' : 's'}
                  </span>
                </label>
              )}
              {selectedFile &&
                visibleSymbolEntries?.map((sym, index) => (
                  <IndexedSymbolButton
                    key={sym.summary_id ?? index}
                    symbol={sym}
                    selected={
                      isCodeView &&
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
              {hotspotFiles.length === 0 && (
                <div className="explorer-hint">
                  No findings in scanned files
                </div>
              )}
              {hotspotFiles.map((entry) => (
                <div
                  key={entry.path}
                  className={`hotspot-item${selectedFile === entry.path ? ' selected' : ''}`}
                  onClick={() => handleSelectFile(entry.path)}
                >
                  <span className="hotspot-name" title={entry.path}>
                    {entry.name}
                  </span>
                  <span className="hotspot-count">
                    <span
                      className={`badge badge-sev badge-sev-${(entry.severity_max || 'low').toLowerCase()}`}
                    >
                      {entry.finding_count}
                    </span>
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="explorer-main-shell">
        <div className="explorer-file-header">
          <div className="explorer-file-header-top">
            <div className="explorer-file-header-copy">
              <span className="explorer-file-label">File</span>
              <span className="explorer-file-path">
                {selectedFile || 'Select a file in Explorer'}
              </span>
            </div>
            {selectedFile && currentViewConfig.supportsFunction && (
              <FunctionSelector
                file={selectedFile}
                selectedFunction={selectedFunction}
                onFunctionChange={handleFunctionChange}
                showFilePath={false}
              />
            )}
          </div>
          <div
            className="explorer-view-tabs"
            role="tablist"
            aria-label="File views"
          >
            {VIEW_CONFIG.map((view) => (
              <button
                key={view.id}
                className={`explorer-view-tab${currentView === view.id ? ' active' : ''}`}
                onClick={() => handleViewSelect(view.id)}
                type="button"
              >
                {view.label}
              </button>
            ))}
          </div>
          {!sameTarget && !loadingTargets && selectedIndex && (
            <div className="explorer-inline-notice">
              This trace belongs to another project.{' '}
              <Link to={findingPath(selectedIndex, scope)}>Open finding</Link>
            </div>
          )}
          {hasInvalidFile && rawFile && (
            <div className="explorer-inline-notice">
              The requested file <code>{rawFile}</code> could not be found.
              Choose another file in Explorer.
            </div>
          )}
          {hasFileLookupError && (
            <div className="explorer-inline-notice explorer-inline-notice-warning">
              Explorer could not validate the selected file right now.
            </div>
          )}
          {invalidFunctionNotice && (
            <div className="explorer-inline-notice">
              {invalidFunctionNotice}
            </div>
          )}
        </div>

        <div className="explorer-main-body">
          {isCodeView ? (
            <>
              {!selectedFile && (
                <EmptyState
                  icon={<ExplorerIcon size={48} />}
                  message={
                    hasInvalidFile
                      ? 'Choose a file from the Explorer to continue.'
                      : 'Select a file from the tree to view its contents.'
                  }
                />
              )}
              {selectedFile && (
                <CodeViewer
                  filePath={selectedFile}
                  findings={findings || undefined}
                  highlights={codeHighlights}
                  highlightLine={highlightLine}
                  scrollRequestKey={location.key}
                  targetId={activeTarget?.id}
                  language={language}
                  initialScrollTop={
                    codeScrollPositionsRef.current[selectedFile]
                  }
                  onScrollPositionChange={(scrollTop) => {
                    codeScrollPositionsRef.current[selectedFile] = scrollTop;
                  }}
                />
              )}
            </>
          ) : (
            analysisContent
          )}
        </div>
      </div>

      {isCodeView && (
        <div className="explorer-right">
          {!selectedFile && (
            <div className="explorer-right-section">
              <div className="explorer-hint">
                Select a file to view analysis details
              </div>
            </div>
          )}

          {selectedFile && (
            <>
              <div className="explorer-right-section">
                <h3>File Summary</h3>
                <div className="explorer-file-meta">
                  {language && <span className="badge">{language}</span>}
                  <span className="meta-text">
                    {findings ? findings.length : 0} finding
                    {findings?.length !== 1 ? 's' : ''}
                  </span>
                </div>
                {findings && findings.length > 0 && (
                  <div className="explorer-sev-breakdown">
                    {Object.entries(sevBreakdown)
                      .sort(([a], [b]) => sevOrder(a) - sevOrder(b))
                      .map(([sev, count]) => (
                        <span
                          key={sev}
                          className={`badge badge-sev badge-sev-${sev.toLowerCase()}`}
                        >
                          {sev}: {count}
                        </span>
                      ))}
                  </div>
                )}
              </div>

              {selectedSymbol?.summary_id && (
                <ReturnInputsPanel
                  path={selectedFile}
                  targetId={activeTarget?.id}
                  symbol={selectedSymbol}
                />
              )}
              {symbolEntries &&
                (symbolId || rawFunction) &&
                !selectedSymbol && (
                  <div className="explorer-right-section explorer-hint">
                    {namedMatches?.length
                      ? `Multiple declarations match ${rawFunction}. Choose one in Symbols.`
                      : 'This symbol is absent from the current index.'}
                  </div>
                )}
              <div className="explorer-right-section">
                <h3>Function inputs</h3>
                {symbolEntries && symbolEntries.length === 0 && (
                  <div className="explorer-hint">No indexed symbols</div>
                )}
                {visibleSymbolEntries?.map((sym, index) => (
                  <IndexedSymbolButton
                    key={sym.summary_id ?? index}
                    symbol={sym}
                    compact
                    selected={
                      !!selectedSymbol &&
                      selectedSymbol.summary_id === sym.summary_id
                    }
                    onSelect={handleSymbolSelect}
                  />
                ))}
                {!showClosures && closureSymbolCount > 0 && (
                  <button
                    className="explorer-symbol-toggle-link"
                    type="button"
                    onClick={() => setShowClosures(true)}
                  >
                    Show {closureSymbolCount} closure
                    {closureSymbolCount === 1 ? '' : 's'}
                  </button>
                )}
              </div>

              <div className="explorer-right-section">
                <h3>Findings</h3>
                {findings && findings.length === 0 && (
                  <div className="explorer-hint">No findings in this file</div>
                )}
                <div className="explorer-findings-list">
                  {findings?.map((finding) => (
                    <button
                      type="button"
                      key={finding.index}
                      className={`explorer-finding-item${sameTarget && selectedIndex === String(finding.index) && scope.scan_id === finding.scan_id ? ' active' : ''}`}
                      onClick={() => handleSelectFinding(finding)}
                    >
                      <span
                        className={`finding-sev-dot sev-${finding.severity.toLowerCase()}`}
                      />
                      <span className="finding-line">L{finding.line}</span>
                      <span className="finding-rule">{finding.rule_id}</span>
                      {finding.message && (
                        <span className="finding-msg" title={finding.message}>
                          {finding.message}
                        </span>
                      )}
                    </button>
                  ))}
                </div>
              </div>
            </>
          )}
          {fullFinding && (
            <div className="explorer-right-section">
              <Link to={findingPath(fullFinding.index, fullFinding)}>
                View finding · {fullFinding.rule_id}
              </Link>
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
        </div>
      )}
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
  currentViewLabel,
  selectedFile,
  selectedFunction,
  functions,
  functionsLoading,
  onBrowseFiles,
}: {
  currentView: ExplorerView;
  currentViewLabel: string;
  selectedFile: string | null;
  selectedFunction: string | null;
  functions: Array<{ name: string }> | undefined;
  functionsLoading: boolean;
  onBrowseFiles: () => void;
}) {
  if (!selectedFile) {
    return (
      <EmptyState
        icon={<ExplorerIcon size={48} />}
        message="Select a file from the tree to view its contents."
      />
    );
  }

  if (currentView === 'summaries') {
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

  if ((functions?.length ?? 0) === 0) {
    return (
      <AnalysisEmptyState
        title="No functions found"
        message="This file does not expose any functions for function-scoped analysis."
      />
    );
  }

  if (!selectedFunction) {
    return (
      <AnalysisEmptyState
        title={`Select a function to inspect ${currentViewLabel}`}
        message={`Choose a function in the header to view ${currentViewLabel.toLowerCase()} for this file.`}
      />
    );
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

function AnalysisEmptyState({
  title,
  message,
  onBrowseFiles,
}: {
  title: string;
  message: string;
  onBrowseFiles?: () => void;
}) {
  return (
    <EmptyState>
      <h3>{title}</h3>
      <p>{message}</p>
      {onBrowseFiles && (
        <button className="btn btn-primary btn-sm" onClick={onBrowseFiles}>
          Browse Files
        </button>
      )}
    </EmptyState>
  );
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

function buildHotspotList(
  rootEntries: TreeEntry[] | undefined,
  loadedChildren: Map<string, TreeEntry[]>,
): TreeEntry[] {
  const files: TreeEntry[] = [];

  function collect(entries: TreeEntry[]) {
    for (const entry of entries) {
      if (entry.entry_type === 'file' && entry.finding_count > 0) {
        files.push(entry);
      }
      if (entry.entry_type === 'dir') {
        const children = loadedChildren.get(entry.path);
        if (children) {
          collect(children);
        }
      }
    }
  }

  if (rootEntries) {
    collect(rootEntries);
  }
  files.sort((a, b) => b.finding_count - a.finding_count);
  return files;
}

function sevOrder(sev: string): number {
  switch (sev) {
    case 'HIGH':
      return 0;
    case 'MEDIUM':
      return 1;
    case 'LOW':
      return 2;
    default:
      return 3;
  }
}

function isExplorerView(value: string | null): value is ExplorerView {
  return VIEW_CONFIG_BY_ID.has(value as ExplorerView);
}

function isPathResolutionError(error: unknown): boolean {
  return (
    error instanceof ApiError && (error.status === 403 || error.status === 404)
  );
}
