import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { findingPath } from '../../api/queries/findings';
import type { FindingView } from '../../api/types';
import { Dropdown, DropdownItem } from '../../components/ui/Dropdown';
import { FindingLink } from '../../components/ui/FindingLink';
import { findingTitle } from '../../utils/findingPresentation';
import { sourcePath } from '../../utils/sourceLocation';
import {
  countSeverities,
  SEVERITIES,
  stateLabel,
  toggleMembership,
} from './queueState';

const QUEUE_ACTIONS = [
  { state: 'investigating', label: 'Mark as investigating', tone: 'default' },
  { state: 'false_positive', label: 'Mark false positive', tone: 'warning' },
  { state: 'suppressed', label: 'Suppress', tone: 'warning' },
  { state: 'accepted_risk', label: 'Accept risk', tone: 'warning' },
] as const;

export type GroupMode = 'none' | 'rule' | 'file' | 'severity';

function severityRank(s?: string): number {
  const v = (s || '').toLowerCase();
  if (v === 'high') return 0;
  if (v === 'medium') return 1;
  if (v === 'low') return 2;
  return 3;
}

interface RuleFilterChipsProps {
  rules: [string, number][];
  selected: Set<string>;
  onToggle: (rule: string) => void;
  onClear: () => void;
}

export function RuleFilterChips({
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

export function FindingsList({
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
              setCollapsedGroups((prev) => toggleMembership(prev, g.key));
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
                    setExpanded((prev) => toggleMembership(prev, key));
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

interface TriageBulkBarProps {
  selectedFindings: FindingView[];
  onAction: (state: string) => void;
  onClear: () => void;
}

export function TriageBulkBar({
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
