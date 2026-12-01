import { FindingLink } from '../components/ui/FindingLink';
import {
  useState,
  useMemo,
  useCallback,
  useEffect,
  type ReactNode,
} from 'react';
import { Link } from 'react-router-dom';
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
import { sourcePath } from '../utils/sourceLocation';
import type { FindingView, AuditEntry, SuppressionRule } from '../api/types';

// ── Helpers ─────────────────────────────────────────────────────────────────

const SEVERITIES = ['High', 'Medium', 'Low'] as const;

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

const QUEUE_ACTIONS = [
  { state: 'investigating', label: 'Mark as investigating', tone: 'default' },
  { state: 'false_positive', label: 'Mark false positive', tone: 'warning' },
  { state: 'suppressed', label: 'Suppress', tone: 'warning' },
  { state: 'accepted_risk', label: 'Accept risk', tone: 'warning' },
] as const;

type GroupMode = 'none' | 'rule' | 'file' | 'severity';

const GROUP_MODES: { value: GroupMode; label: string }[] = [
  { value: 'none', label: 'None' },
  { value: 'rule', label: 'Rule' },
  { value: 'file', label: 'File' },
  { value: 'severity', label: 'Severity' },
];

function stateLabel(s: string): string {
  return s.replace(/_/g, ' ');
}

function severityRank(s?: string): number {
  const v = (s || '').toLowerCase();
  if (v === 'high') return 0;
  if (v === 'medium') return 1;
  if (v === 'low') return 2;
  return 3;
}

function countSeverities(findings: FindingView[]) {
  const counts: Record<string, number> = {};
  for (const finding of findings) {
    const severity = (finding.severity || 'low').toLowerCase();
    counts[severity] = (counts[severity] ?? 0) + 1;
  }
  return counts;
}

// ── Rule Filter Chips ───────────────────────────────────────────────────────

interface RuleFilterChipsProps {
  rules: [string, number][];
  selected: Set<string>;
  onToggle: (rule: string) => void;
  onClear: () => void;
}

function RuleFilterChips({
  rules,
  selected,
  onToggle,
  onClear,
}: RuleFilterChipsProps) {
  const [showMore, setShowMore] = useState(false);
  if (rules.length === 0) return null;

  const collapsed = rules.filter(
    ([rule], index) => index < 5 || selected.has(rule),
  );
  const visible = showMore ? rules : collapsed;
  const hiddenCount = rules.length - collapsed.length;

  return (
    <div className="triage-rule-filter">
      <span className="triage-rule-filter-label">Rules:</span>
      {visible.map(([rule, count]) => {
        const active = selected.has(rule);
        return (
          <button
            key={rule}
            type="button"
            className={`rule-chip${active ? ' active' : ''}`}
            onClick={() => onToggle(rule)}
            aria-pressed={active}
            title={rule}
          >
            <span className="rule-chip-name">{rule}</span>
            <span className="rule-chip-count">{count}</span>
            {active && (
              <span className="rule-chip-x" aria-hidden>
                ×
              </span>
            )}
          </button>
        );
      })}
      {hiddenCount > 0 && (
        <button
          type="button"
          className="triage-rule-more"
          aria-expanded={showMore}
          onClick={() => setShowMore((v) => !v)}
        >
          {showMore ? 'Show less' : `+ ${hiddenCount} more`}
        </button>
      )}
      {selected.size > 0 && (
        <button type="button" className="triage-rule-clear" onClick={onClear}>
          Clear
        </button>
      )}
    </div>
  );
}

// ── Finding Row ─────────────────────────────────────────────────────────────

interface FindingRowProps {
  scanRoot?: string;
  finding: FindingView;
  selected: boolean;
  expanded: boolean;
  onToggleSelect: () => void;
  onToggleExpand: () => void;
  onTriage: (finding: FindingView, state: string) => void;
}

function FindingRow({
  scanRoot,
  finding: f,
  selected,
  expanded,
  onToggleSelect,
  onToggleExpand,
  onTriage,
}: FindingRowProps) {
  const ts = f.triage_state || 'open';
  const sev = (f.severity || 'low').toLowerCase();
  const conf = f.confidence?.toLowerCase();
  const terminal = ts !== 'open' && ts !== 'investigating';

  const handleRowClick = (e: React.MouseEvent<HTMLDivElement>) => {
    // Don't toggle when clicking interactive children
    const tgt = e.target as HTMLElement;
    if (tgt.closest('button, input, a, [role="menu"]')) return;
    onToggleExpand();
  };

  return (
    <div
      className={`finding-row${selected ? ' selected' : ''}${expanded ? ' expanded' : ''} finding-row--sev-${sev} finding-row--state-${ts}`}
    >
      <div className="finding-row-main" onClick={handleRowClick}>
        <input
          type="checkbox"
          className="finding-row-check"
          checked={selected}
          onChange={onToggleSelect}
          onClick={(e) => e.stopPropagation()}
          aria-label="Select finding"
        />
        <span className={`finding-row-sev sev-${sev}`}>
          {f.severity || 'Low'}
        </span>
        <div className="finding-row-body">
          <div className="finding-row-title">
            <FindingLink
              to={findingPath(f.index, f)}
              className="finding-row-rule"
              title={`${f.rule_id} at ${f.path}:${f.line}`}
            >
              {findingTitle(f)}
            </FindingLink>
            {ts !== 'open' && (
              <span className={`finding-row-state badge-triage-${ts}`}>
                {stateLabel(ts)}
              </span>
            )}
          </div>
          <div className="finding-row-meta">
            <span className="finding-row-path" title={f.path}>
              {sourcePath(f.path, f.scan_root ?? scanRoot)}
              <span className="finding-row-line">:{f.line}</span>
            </span>
            {conf && conf !== 'high' && (
              <span className={`finding-row-conf conf-${conf}`}>
                {conf} conf
              </span>
            )}
            {f.language && (
              <span className="finding-row-lang">{f.language}</span>
            )}
          </div>
        </div>
        <div className="finding-row-actions">
          <Dropdown
            align="right"
            trigger={({ buttonProps }) => (
              <button
                {...buttonProps}
                type="button"
                className="btn btn-sm finding-row-kebab"
                aria-label="More actions"
              >
                ⋯
              </button>
            )}
          >
            {({ close }) => (
              <>
                {QUEUE_ACTIONS.filter(
                  (action) =>
                    action.state !== ts &&
                    !(action.state === 'investigating' && terminal),
                ).map((action) => (
                  <DropdownItem
                    key={action.state}
                    tone={action.tone}
                    onClick={() => {
                      onTriage(f, action.state);
                      close();
                    }}
                  >
                    {action.label}
                  </DropdownItem>
                ))}
                {ts === 'investigating' && (
                  <DropdownItem
                    onClick={() => {
                      onTriage(f, 'fixed');
                      close();
                    }}
                  >
                    Mark fixed
                  </DropdownItem>
                )}
                {terminal && (
                  <DropdownItem
                    onClick={() => {
                      onTriage(f, 'open');
                      close();
                    }}
                  >
                    Reopen
                  </DropdownItem>
                )}
              </>
            )}
          </Dropdown>
          <button
            type="button"
            className="finding-row-chevron"
            onClick={onToggleExpand}
            aria-label={expanded ? 'Collapse details' : 'Expand details'}
            aria-expanded={expanded}
          >
            <span className={`chev${expanded ? ' open' : ''}`}>▾</span>
          </button>
        </div>
      </div>
      {expanded && <FindingRowDetails finding={f} />}
    </div>
  );
}

function FindingRowDetails({ finding: f }: { finding: FindingView }) {
  const sourceLabels = f.labels.filter(
    ([k]) => k === 'source' || k === 'sink' || k === 'sanitizer',
  );
  return (
    <div className="finding-row-details">
      <div className="finding-row-details-grid">
        <div className="finding-row-details-item">
          <div className="finding-row-details-label">Rule</div>
          <code className="finding-row-details-path">{f.rule_id}</code>
        </div>
        {f.message && f.message !== findingTitle(f) && (
          <div className="finding-row-details-item">
            <div className="finding-row-details-label">Message</div>
            <div className="finding-row-details-text">{f.message}</div>
          </div>
        )}
        {sourceLabels.length > 0 && (
          <div className="finding-row-details-item">
            <div className="finding-row-details-label">Flow</div>
            <div className="finding-row-details-labels">
              {sourceLabels.map(([k, v], i) => (
                <span key={`${k}-${v}-${i}`} className={`cap-badge-${k}`}>
                  <span className="cap-key">{k}</span>
                  <span className="cap-val">{v}</span>
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ── Group Header ────────────────────────────────────────────────────────────

interface GroupHeaderProps {
  label: string;
  count: number;
  severityMix: Record<string, number>;
  collapsed: boolean;
  onToggle: () => void;
  allSelected: boolean;
  someSelected: boolean;
  onToggleAll: () => void;
}

function GroupHeader({
  label,
  count,
  severityMix,
  collapsed,
  onToggle,
  allSelected,
  someSelected,
  onToggleAll,
}: GroupHeaderProps) {
  return (
    <div className={`finding-group-header${collapsed ? ' collapsed' : ''}`}>
      <input
        type="checkbox"
        className="finding-group-check"
        checked={allSelected}
        ref={(el) => {
          if (el) el.indeterminate = someSelected && !allSelected;
        }}
        onChange={onToggleAll}
        aria-label="Select all in group"
      />
      <button
        type="button"
        className="finding-group-toggle"
        onClick={onToggle}
        aria-expanded={!collapsed}
      >
        <span className={`chev${collapsed ? '' : ' open'}`}>▾</span>
        <span className="finding-group-label">{label}</span>
        <span className="finding-group-count">{count}</span>
      </button>
      <div className="finding-group-sev">
        {SEVERITIES.map((sev) => {
          const n = severityMix[sev.toLowerCase()] ?? 0;
          if (n === 0) return null;
          return (
            <span
              key={sev}
              className={`finding-group-sev-pill sev-${sev.toLowerCase()}`}
            >
              {n} {sev}
            </span>
          );
        })}
      </div>
    </div>
  );
}

// ── Findings List ───────────────────────────────────────────────────────────

interface Group {
  key: string;
  label: string;
  findings: FindingView[];
  severityMix: Record<string, number>;
}

function buildGroups(
  findings: FindingView[],
  mode: GroupMode,
  scanRoot?: string,
): Group[] {
  if (mode === 'none') {
    return [{ key: 'all', label: 'All findings', findings, severityMix: {} }];
  }

  const bucket = new Map<string, FindingView[]>();
  const labelFor = (f: FindingView): string => {
    if (mode === 'rule') return f.rule_id || '(unknown rule)';
    if (mode === 'file')
      return sourcePath(f.path, f.scan_root ?? scanRoot) || '(unknown file)';
    if (mode === 'severity') return f.severity || 'Low';
    return 'All';
  };

  for (const f of findings) {
    const k = labelFor(f);
    const arr = bucket.get(k);
    if (arr) arr.push(f);
    else bucket.set(k, [f]);
  }

  const groups: Group[] = Array.from(bucket.entries()).map(([key, items]) => {
    return {
      key,
      label: key,
      findings: items,
      severityMix: countSeverities(items),
    };
  });

  if (mode === 'severity') {
    groups.sort((a, b) => severityRank(a.key) - severityRank(b.key));
  } else {
    groups.sort((a, b) => b.findings.length - a.findings.length);
  }
  return groups;
}

interface FindingsListProps {
  scanRoot?: string;
  emptyMessage: string;
  findings: FindingView[];
  groupMode: GroupMode;
  selected: Set<string>;
  onToggleSelect: (id: string) => void;
  onToggleSelectMany: (ids: string[], select: boolean) => void;
  onTriage: (finding: FindingView, state: string) => void;
}

function FindingsList({
  scanRoot,
  emptyMessage,
  findings,
  groupMode,
  selected,
  onToggleSelect,
  onToggleSelectMany,
  onTriage,
}: FindingsListProps) {
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(
    new Set(),
  );
  const [showCount, setShowCount] = useState(200);

  useEffect(() => {
    setShowCount(200);
  }, [groupMode, findings.length]);

  const groups = useMemo(
    () => buildGroups(findings, groupMode, scanRoot),
    [findings, groupMode, scanRoot],
  );

  if (findings.length === 0) {
    return (
      <div className="empty-state">
        <h3>{emptyMessage}</h3>
      </div>
    );
  }

  // Apply show-count to the flat list for pagination-like slicing
  let shown = 0;
  const rendered: ReactNode[] = [];

  for (const g of groups) {
    if (shown >= showCount) break;
    const collapsed = collapsedGroups.has(g.key);
    const ids = g.findings.map((f) => findingPath(f.index, f));
    const allSel = ids.length > 0 && ids.every((id) => selected.has(id));
    const someSel = ids.some((id) => selected.has(id));

    rendered.push(
      <div key={`g-${g.key}`} className="finding-group">
        {groupMode !== 'none' && (
          <GroupHeader
            label={g.label}
            count={g.findings.length}
            severityMix={g.severityMix}
            collapsed={collapsed}
            onToggle={() => {
              setCollapsedGroups((prev) => {
                const next = new Set(prev);
                if (next.has(g.key)) next.delete(g.key);
                else next.add(g.key);
                return next;
              });
            }}
            allSelected={allSel}
            someSelected={someSel}
            onToggleAll={() => onToggleSelectMany(ids, !allSel)}
          />
        )}
        {!collapsed && (
          <div className="finding-group-body">
            {g.findings.map((f) => {
              if (shown >= showCount) return null;
              shown += 1;
              const key = findingPath(f.index, f);
              return (
                <FindingRow
                  key={key}
                  scanRoot={scanRoot}
                  finding={f}
                  selected={selected.has(key)}
                  expanded={expanded.has(key)}
                  onToggleSelect={() => onToggleSelect(key)}
                  onToggleExpand={() => {
                    setExpanded((prev) => {
                      const next = new Set(prev);
                      if (next.has(key)) next.delete(key);
                      else next.add(key);
                      return next;
                    });
                  }}
                  onTriage={onTriage}
                />
              );
            })}
          </div>
        )}
      </div>,
    );
  }

  const total = findings.length;
  const hasMore = showCount < total;

  return (
    <div className="finding-list" data-group={groupMode}>
      {rendered}
      {hasMore && (
        <div className="finding-list-more">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => setShowCount((n) => n + 200)}
          >
            Show {Math.min(200, total - showCount)} more
          </button>
          <span className="finding-list-more-count">
            Showing {Math.min(showCount, total)} of {total.toLocaleString()}
          </span>
        </div>
      )}
    </div>
  );
}

// ── Bulk Action Bar ─────────────────────────────────────────────────────────

interface TriageBulkBarProps {
  selectedFindings: FindingView[];
  onAction: (state: string) => void;
  onClear: () => void;
}

function TriageBulkBar({
  selectedFindings,
  onAction,
  onClear,
}: TriageBulkBarProps) {
  if (selectedFindings.length === 0) return null;
  return (
    <div className="bulk-action-bar triage-bulk-bar visible">
      <span className="bulk-count">
        {selectedFindings.length.toLocaleString()} selected
      </span>
      <div className="bulk-actions">
        {QUEUE_ACTIONS.map((action) => (
          <button
            key={action.state}
            type="button"
            className={`btn btn-sm${action.tone === 'warning' ? ' bulk-menu-btn--warning' : ''}`}
            disabled={selectedFindings.every(
              (finding) => finding.triage_state === action.state,
            )}
            onClick={() => onAction(action.state)}
          >
            {action.label}
          </button>
        ))}
        <div className="bulk-divider" aria-hidden />
        <button type="button" className="btn btn-sm" onClick={onClear}>
          Clear selection
        </button>
      </div>
    </div>
  );
}

// ── Suppression Rules Tab ───────────────────────────────────────────────────

function SuppressionRulesTab({
  rules,
  onDelete,
}: {
  rules: SuppressionRule[];
  onDelete: (id: number) => void;
}) {
  if (rules.length === 0) {
    return (
      <div className="empty-state">
        <h3>No suppression rules</h3>
        <p>
          Select a finding on the <Link to="/findings">Findings</Link> page,
          then choose <strong>Suppress by pattern</strong> from the Suppress
          menu.
        </p>
      </div>
    );
  }

  return (
    <div className="table-wrap">
      <table className="triage-rules-table">
        <thead>
          <tr>
            <th>Type</th>
            <th>Pattern</th>
            <th>State</th>
            <th>Note</th>
            <th>Created</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          {rules.map((r) => (
            <tr key={r.id}>
              <td data-label="Type">
                <span className="badge">{r.suppress_by}</span>
              </td>
              <td data-label="Pattern">
                <code>{r.match_value}</code>
              </td>
              <td data-label="State">
                <span className={`badge badge-triage-${r.state}`}>
                  {stateLabel(r.state)}
                </span>
              </td>
              <td data-label="Note">{r.note || '-'}</td>
              <td
                data-label="Created"
                style={{ fontSize: 'var(--text-xs)', whiteSpace: 'nowrap' }}
              >
                {r.created_at ? r.created_at.substring(0, 10) : '-'}
              </td>
              <td data-label="Action">
                <button
                  className="btn btn-sm btn-danger"
                  onClick={() => onDelete(r.id)}
                >
                  Delete
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ── Audit Log Tab ───────────────────────────────────────────────────────────

function auditActionLabel(entry: AuditEntry): string {
  switch (entry.action) {
    case 'edit_note':
      return entry.note ? 'Note edited' : 'Note cleared';
    case 'import_note':
      return 'Note imported';
    case 'bulk_set_state':
      return 'Bulk edit';
    case 'set_state':
      return 'Edit';
    default:
      return stateLabel(entry.action);
  }
}

function AuditLogTab({ entries }: { entries: AuditEntry[] }) {
  if (entries.length === 0) {
    return (
      <div className="empty-state">
        <h3>No audit entries yet</h3>
      </div>
    );
  }

  return (
    <div className="table-wrap">
      <table className="triage-audit-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Fingerprint</th>
            <th>Action</th>
            <th>Transition</th>
            <th>Note</th>
          </tr>
        </thead>
        <tbody>
          {entries.map((e) => (
            <tr key={e.id}>
              <td
                data-label="Time"
                style={{ fontSize: 'var(--text-xs)', whiteSpace: 'nowrap' }}
              >
                {e.timestamp
                  ? e.timestamp.substring(0, 19).replace('T', ' ')
                  : '-'}
              </td>
              <td
                data-label="Fingerprint"
                style={{ fontSize: 'var(--text-xs)' }}
              >
                <code title={e.fingerprint}>
                  {e.fingerprint.substring(0, 12)}
                </code>
              </td>
              <td data-label="Action">{auditActionLabel(e)}</td>
              <td data-label="Transition">
                {e.previous_state !== e.new_state && (
                  <>
                    <span className={`badge badge-triage-${e.previous_state}`}>
                      {stateLabel(e.previous_state)}
                    </span>
                    <span className="triage-arrow">&rarr;</span>
                  </>
                )}
                <span className={`badge badge-triage-${e.new_state}`}>
                  {stateLabel(e.new_state)}
                </span>
              </td>
              <td data-label="Note" style={{ fontSize: 'var(--text-xs)' }}>
                {e.note || '-'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ── Triage Page ─────────────────────────────────────────────────────────────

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
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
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
    const next = new Set(selectedRules);
    if (next.has(rule)) next.delete(rule);
    else next.add(rule);
    updateParams({ rule: [...next] });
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
