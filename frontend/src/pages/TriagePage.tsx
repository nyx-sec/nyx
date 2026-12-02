import { useCallback, useEffect, useMemo, useState } from 'react';
import { useToast } from '../contexts/ToastContext';
import { findingPath, useTriageFindings } from '../api/queries/findings';
import {
  useTriageAudit,
  useSuppressions,
  useSyncStatus,
} from '../api/queries/triage';
import {
  useBulkTriage,
  useDeleteSuppression,
  useTriageExport,
  useTriageImport,
} from '../api/mutations/triage';
import { LoadingState } from '../components/ui/LoadingState';
import { Pagination } from '../components/ui/Pagination';
import { ErrorState } from '../components/ui/ErrorState';
import { Dropdown, DropdownItem } from '../components/ui/Dropdown';
import { PageHeaderSummary } from '../components/layout/PageHeaderSummary';
import { useViewSearchParams } from '../hooks/useViewSearchParams';
import { usePageTitle } from '../hooks/usePageTitle';
import { findingTitle } from '../utils/findingPresentation';
import type { FindingView } from '../api/types';
import {
  FindingsList,
  RuleFilterChips,
  TriageBulkBar,
  type GroupMode,
} from './triage/FindingsQueue';
import { AuditLogTab, SuppressionRulesTab } from './triage/TriageTables';
import {
  countSeverities,
  SEVERITIES,
  toggleMembership,
} from './triage/queueState';

const STATE_FILTERS: { value: string; label: string }[] = [
  { value: 'needs_attention', label: 'Needs attention' },
  { value: 'all', label: 'All findings' },
  { value: 'open', label: 'Open' },
  { value: 'investigating', label: 'Investigating' },
  { value: 'false_positive', label: 'False positive' },
  { value: 'accepted_risk', label: 'Accepted risk' },
  { value: 'suppressed', label: 'Suppressed' },
  { value: 'fixed', label: 'Fixed' },
];

const GROUP_MODES: { value: GroupMode; label: string }[] = [
  { value: 'none', label: 'None' },
  { value: 'rule', label: 'Rule' },
  { value: 'file', label: 'File' },
  { value: 'severity', label: 'Severity' },
];

type TriageTab = 'findings' | 'rules' | 'audit';

export function TriagePage() {
  usePageTitle('Triage');
  const [params, updateParams] = useViewSearchParams();
  const triageFilter =
    STATE_FILTERS.find((filter) => filter.value === params.get('state'))
      ?.value ?? 'needs_attention';
  const groupMode =
    GROUP_MODES.find((mode) => mode.value === params.get('group'))?.value ??
    'none';
  const selectedRules = useMemo(() => new Set(params.getAll('rule')), [params]);
  const search = params.get('search') ?? '';
  const [activeTab, setActiveTab] = useState<TriageTab>('findings');
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const [auditPage, setAuditPage] = useState(1);
  const [auditPerPage, setAuditPerPage] = useState(100);
  const findingsQuery = useTriageFindings();
  const auditQuery = useTriageAudit({
    page: auditPage,
    per_page: auditPerPage,
  });
  const rulesQuery = useSuppressions();
  const findingsPage = findingsQuery.data;
  const auditData = auditQuery.data;
  const suppressionData = rulesQuery.data;
  const activeQuery = {
    findings: findingsQuery,
    audit: auditQuery,
    rules: rulesQuery,
  }[activeTab];
  useEffect(() => {
    if (auditData) {
      const lastPage = Math.max(1, Math.ceil(auditData.total / auditPerPage));
      if (auditPage > lastPage) setAuditPage(lastPage);
    }
  }, [auditData, auditPage, auditPerPage]);
  const { data: syncStatus } = useSyncStatus();

  const bulkTriage = useBulkTriage();
  const deleteSuppression = useDeleteSuppression();
  const triageExport = useTriageExport();
  const triageImport = useTriageImport();
  const toast = useToast();

  const findings = useMemo(() => findingsPage?.findings ?? [], [findingsPage]);
  const auditEntries = useMemo(() => auditData?.entries ?? [], [auditData]);
  const suppressionRules = useMemo(
    () => suppressionData?.rules ?? [],
    [suppressionData],
  );

  const searchResults = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) return findings;
    return findings.filter((finding) =>
      `${findingTitle(finding)} ${finding.rule_id} ${finding.path} ${finding.message ?? ''}`
        .toLowerCase()
        .includes(query),
    );
  }, [findings, search]);

  const { stateCounts, topRules, filtered } = useMemo(() => {
    const stateCounts: Record<string, number> = { all: 0 };
    const ruleCounts = new Map<string, number>(
      Array.from(selectedRules, (rule) => [rule, 0]),
    );
    const filtered: FindingView[] = [];
    for (const finding of searchResults) {
      const state = finding.triage_state || 'open';
      const matchesRule =
        !selectedRules.size || selectedRules.has(finding.rule_id);
      if (matchesRule) {
        stateCounts.all += 1;
        stateCounts[state] = (stateCounts[state] ?? 0) + 1;
      }

      const matchesState =
        triageFilter === 'needs_attention'
          ? state === 'open' || state === 'investigating'
          : triageFilter === 'all' || triageFilter === state;
      if (matchesState) {
        ruleCounts.set(
          finding.rule_id,
          (ruleCounts.get(finding.rule_id) ?? 0) + 1,
        );
        if (matchesRule) filtered.push(finding);
      }
    }
    stateCounts.needs_attention =
      (stateCounts.open ?? 0) + (stateCounts.investigating ?? 0);
    const topRules = [...ruleCounts.entries()].sort(
      (a, b) => b[1] - a[1] || a[0].localeCompare(b[0]),
    );
    return { stateCounts, topRules, filtered };
  }, [searchResults, selectedRules, triageFilter]);
  const severityCounts = useMemo(() => countSeverities(filtered), [filtered]);

  const selectedFindings = useMemo(
    () =>
      selected.size
        ? filtered.filter((finding) =>
            selected.has(findingPath(finding.index, finding)),
          )
        : [],
    [filtered, selected],
  );
  useEffect(() => {
    if (selectedFindings.length !== selected.size) {
      setSelected(
        new Set(
          selectedFindings.map((finding) =>
            findingPath(finding.index, finding),
          ),
        ),
      );
    }
  }, [selectedFindings, selected.size]);

  // Row indices belong to a single scan.
  const targetId = findings[0]?.target_id;
  const scanId = findings[0]?.scan_id;
  useEffect(() => {
    setSelected(new Set());
  }, [triageFilter, selectedRules, search, groupMode, targetId, scanId]);

  const handleTriage = useCallback(
    (finding: FindingView, state: string) => {
      bulkTriage.mutate({
        fingerprints: [finding.fingerprint],
        target_id: finding.target_id,
        scan_id: finding.scan_id,
        state,
      });
    },
    [bulkTriage],
  );

  const handleToggleSelect = useCallback((id: string) => {
    setSelected((prev) => toggleMembership(prev, id));
  }, []);

  const handleToggleSelectMany = useCallback(
    (ids: string[], select: boolean) => {
      setSelected((prev) => {
        const next = new Set(prev);
        for (const id of ids) {
          if (select) next.add(id);
          else next.delete(id);
        }
        return next;
      });
    },
    [],
  );

  const handleBulkAction = useCallback(
    (state: string) => {
      const changed = selectedFindings.filter(
        (finding) => finding.triage_state !== state,
      );
      if (changed.length === 0) return;
      bulkTriage.mutate(
        {
          fingerprints: changed.map((f) => f.fingerprint),
          target_id: changed[0].target_id,
          scan_id: changed[0].scan_id,
          state,
        },
        { onSuccess: () => setSelected(new Set()) },
      );
    },
    [bulkTriage, selectedFindings],
  );

  const handleToggleRule = (rule: string) => {
    updateParams({ rule: [...toggleMembership(selectedRules, rule)] });
  };

  const handleDeleteRule = useCallback(
    (id: number) => {
      deleteSuppression.mutate(id, {
        onError: (err) => toast.error(err.message, 'Could not delete rule'),
      });
    },
    [deleteSuppression, toast],
  );

  const handleExport = useCallback(() => {
    triageExport.mutate(undefined, {
      onSuccess: () => toast.success('Saved to .nyx/triage.json'),
      onError: (err) => toast.error(err.message, 'Export failed'),
    });
  }, [toast, triageExport]);

  const handleImport = useCallback(() => {
    triageImport.mutate(undefined, {
      onSuccess: ({ imported, total_in_file, suppression_rules }) => {
        const decisions = `${imported} of ${total_in_file} ${total_in_file === 1 ? 'decision' : 'decisions'}`;
        const rules = suppression_rules
          ? ` and ${suppression_rules} suppression ${suppression_rules === 1 ? 'rule' : 'rules'}`
          : '';
        toast.success(`Imported ${decisions}${rules}`);
      },
      onError: (err) => toast.error(err.message, 'Import failed'),
    });
  }, [toast, triageImport]);

  const currentStateLabel =
    STATE_FILTERS.find((s) => s.value === triageFilter)?.label ??
    'Needs attention';
  const currentGroupLabel =
    GROUP_MODES.find((g) => g.value === groupMode)?.label ?? 'None';

  return (
    <div className="triage-page page-shell">
      {activeTab === 'findings' &&
        findingsQuery.isSuccess &&
        filtered.length > 0 && (
          <PageHeaderSummary>
            <div
              className="triage-header-severity"
              role="group"
              aria-label="Finding severities"
            >
              {SEVERITIES.map((severity) => {
                const key = severity.toLowerCase();
                const count = severityCounts[key];
                return count ? (
                  <span
                    className={`triage-sev-stat triage-sev-${key}`}
                    key={key}
                  >
                    <span className="triage-sev-dot" aria-hidden />
                    <span className="triage-sev-count">
                      {count.toLocaleString()}
                    </span>{' '}
                    <span className="triage-sev-name">{severity}</span>
                  </span>
                ) : null;
              })}
            </div>
          </PageHeaderSummary>
        )}

      <div className="triage-tabs-row">
        <div className="triage-tabs" role="group" aria-label="Triage views">
          <button
            className={`triage-tab${activeTab === 'findings' ? ' active' : ''}`}
            aria-pressed={activeTab === 'findings'}
            onClick={() => setActiveTab('findings')}
          >
            Findings{' '}
            {findingsQuery.isSuccess && (
              <span className="triage-tab-count">
                {findings.length.toLocaleString()}
              </span>
            )}
          </button>
          <button
            className={`triage-tab${activeTab === 'rules' ? ' active' : ''}${suppressionRules.length === 0 ? ' empty' : ''}`}
            aria-pressed={activeTab === 'rules'}
            onClick={() => setActiveTab('rules')}
          >
            Suppression rules
            {suppressionRules.length > 0 && (
              <span className="triage-tab-count">
                {suppressionRules.length}
              </span>
            )}
          </button>
          <button
            className={`triage-tab${activeTab === 'audit' ? ' active' : ''}${auditEntries.length === 0 ? ' empty' : ''}`}
            aria-pressed={activeTab === 'audit'}
            onClick={() => setActiveTab('audit')}
          >
            Audit log
            {auditData && auditData.total > 0 && (
              <span className="triage-tab-count">
                {auditData.total.toLocaleString()}
              </span>
            )}
          </button>
        </div>
        <div className="triage-sync-controls">
          {syncStatus ? (
            syncStatus.sync_enabled ? (
              syncStatus.file_exists ? (
                <span className="triage-sync-status">
                  <span className="triage-sync-dot synced" />
                  <span className="triage-sync-text">
                    {syncStatus.decisions.toLocaleString()}{' '}
                    {syncStatus.decisions === 1 ? 'decision' : 'decisions'} in
                    sync file
                  </span>
                </span>
              ) : (
                <span className="triage-sync-status">
                  <span className="triage-sync-dot unsynced" /> No sync file
                </span>
              )
            ) : (
              <span className="triage-sync-status">
                <span className="triage-sync-dot unsynced" /> Sync off
              </span>
            )
          ) : null}
          <button
            className="btn btn-sm"
            onClick={handleExport}
            disabled={triageExport.isPending || triageImport.isPending}
          >
            Export
          </button>
          {syncStatus?.file_exists && (
            <button
              className="btn btn-sm"
              onClick={handleImport}
              disabled={triageExport.isPending || triageImport.isPending}
            >
              Import
            </button>
          )}
        </div>
      </div>

      {activeQuery.isLoading && <LoadingState />}
      {activeQuery.error && <ErrorState error={activeQuery.error} />}
      {activeTab === 'findings' && findingsQuery.isSuccess && (
        <>
          <div className="triage-controls">
            <Dropdown
              align="left"
              trigger={({ open, buttonProps }) => (
                <button
                  {...buttonProps}
                  type="button"
                  className="btn btn-sm triage-control-btn"
                >
                  State: <strong>{currentStateLabel}</strong>
                  <span
                    className={`bulk-caret${open ? ' bulk-caret--open' : ''}`}
                  >
                    ▾
                  </span>
                </button>
              )}
            >
              {({ close }) =>
                STATE_FILTERS.map((opt) => (
                  <DropdownItem
                    key={opt.value}
                    hint={(stateCounts[opt.value] ?? 0).toLocaleString()}
                    checked={triageFilter === opt.value}
                    onClick={() => {
                      updateParams({
                        state:
                          opt.value === 'needs_attention' ? null : opt.value,
                      });
                      close();
                    }}
                  >
                    {opt.label}
                  </DropdownItem>
                ))
              }
            </Dropdown>
            <Dropdown
              align="left"
              trigger={({ open, buttonProps }) => (
                <button
                  {...buttonProps}
                  type="button"
                  className="btn btn-sm triage-control-btn"
                >
                  Group by: <strong>{currentGroupLabel}</strong>
                  <span
                    className={`bulk-caret${open ? ' bulk-caret--open' : ''}`}
                  >
                    ▾
                  </span>
                </button>
              )}
            >
              {({ close }) =>
                GROUP_MODES.map((opt) => (
                  <DropdownItem
                    key={opt.value}
                    checked={groupMode === opt.value}
                    onClick={() => {
                      updateParams({
                        group: opt.value === 'none' ? null : opt.value,
                      });
                      close();
                    }}
                  >
                    {opt.label}
                  </DropdownItem>
                ))
              }
            </Dropdown>
            <input
              className="triage-search"
              type="search"
              placeholder="Search rule, file, message..."
              aria-label="Search findings"
              value={search}
              onChange={(e) => updateParams({ search: e.target.value }, true)}
            />
          </div>

          <RuleFilterChips
            rules={topRules}
            selected={selectedRules}
            onToggle={handleToggleRule}
            onClear={() => updateParams({ rule: null })}
          />

          {bulkTriage.isError && <p role="alert">{bulkTriage.error.message}</p>}

          <TriageBulkBar
            selectedFindings={selectedFindings}
            onAction={handleBulkAction}
            onClear={() => setSelected(new Set())}
          />

          <FindingsList
            scanRoot={findingsPage?.scan_root}
            emptyMessage={
              findings.length === 0
                ? 'No findings'
                : selectedRules.size || search.trim()
                  ? 'No findings match these filters'
                  : triageFilter === 'needs_attention'
                    ? 'No findings need attention'
                    : `No ${currentStateLabel.toLowerCase()} findings`
            }
            findings={filtered}
            groupMode={groupMode}
            selected={selected}
            onToggleSelect={handleToggleSelect}
            onToggleSelectMany={handleToggleSelectMany}
            onTriage={handleTriage}
          />
        </>
      )}

      {activeTab === 'rules' && rulesQuery.isSuccess && (
        <SuppressionRulesTab
          rules={suppressionRules}
          onDelete={handleDeleteRule}
        />
      )}

      {activeTab === 'audit' && auditQuery.isSuccess && (
        <>
          <AuditLogTab entries={auditEntries} />
          {auditQuery.data.total > auditPerPage && (
            <Pagination
              page={auditPage}
              perPage={auditPerPage}
              total={auditQuery.data.total}
              onPageChange={setAuditPage}
              onPerPageChange={(size) => {
                setAuditPerPage(size);
                setAuditPage(1);
              }}
            />
          )}
        </>
      )}
    </div>
  );
}
