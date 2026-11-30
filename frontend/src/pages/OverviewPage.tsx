import { Link, useNavigate } from 'react-router-dom';
import { useHealth } from '../api/queries/health';
import { useOverview } from '../api/queries/overview';
import { findingPath, useFindings } from '../api/queries/findings';
import { usePinBaseline, useUnpinBaseline } from '../api/mutations/baseline';
import { LoadingState } from '../components/ui/LoadingState';
import { ErrorState } from '../components/ui/ErrorState';
import { HorizontalBarChart } from '../components/charts/HorizontalBarChart';
import { sourcePath } from '../utils/sourceLocation';
import { OverviewIcon } from '../components/icons/Icons';
import { truncPath } from '../utils/truncPath';
import {
  HealthScoreCard,
  BacklogCard,
  ConfidenceDistributionChart,
  ScannerQualityPanel,
  HotSinksList,
  OwaspChart,
  WeightedTopFiles,
  LanguageHealthTable,
  SuppressionHygieneCard,
  BaselinePinControl,
} from '../components/overview/OverviewWidgets';
import type { OverviewCount, ScanSummary } from '../api/types';
import { usePageTitle } from '../hooks/usePageTitle';

export function OverviewPage({ onStartScan }: { onStartScan: () => void }) {
  usePageTitle('Overview');
  const navigate = useNavigate();
  const { data: overview, isLoading, error, refetch } = useOverview();
  const { data: health } = useHealth();
  const pinBaseline = usePinBaseline();
  const unpinBaseline = useUnpinBaseline();

  if (isLoading) {
    return <LoadingState message="Loading overview..." />;
  }

  if (error) {
    return (
      <ErrorState
        title="Error loading overview"
        error={error}
        onRetry={() => refetch()}
      />
    );
  }

  if (!overview) {
    return <LoadingState message="Loading overview..." />;
  }

  // Empty state
  if (overview.state === 'empty') {
    return (
      <div className="overview-empty">
        <OverviewIcon size={48} />
        <h2>No scans yet</h2>
        <button type="button" className="btn btn-primary" onClick={onStartScan}>
          Start scan
        </button>
      </div>
    );
  }

  const compareUrl =
    overview.previous_scan_id && overview.latest_scan_id
      ? `/scans/compare/${encodeURIComponent(overview.previous_scan_id)}/${encodeURIComponent(overview.latest_scan_id)}`
      : undefined;
  const categoryItems = (overview.issue_categories ?? [])
    .slice(0, 8)
    .map((b) => ({ label: b.label, value: b.count, color: 'var(--accent)' }));
  const confidence = overview.confidence_distribution;
  const showConfidence =
    confidence &&
    confidence.high + confidence.medium + confidence.low + confidence.none > 0;
  const owasp = (overview.owasp_buckets ?? []).filter(
    (bucket) => bucket.count > 0,
  );
  const topFiles = overview.weighted_top_files ?? [];
  const languages = overview.language_health ?? [];
  const sinks = overview.hot_sinks ?? [];
  const hygiene = overview.suppression_hygiene;
  const showHygiene =
    hygiene &&
    hygiene.fingerprint_level +
      hygiene.file_level +
      hygiene.rule_level +
      hygiene.rule_in_file_level >
      0;

  return (
    <div className="overview-page page-shell">
      <HealthScoreCard
        health={overview.health}
        total={overview.total_findings}
        openBySeverity={overview.open_by_severity}
        latestScanId={overview.latest_scan_id}
        latestScanAt={overview.latest_scan_at}
      />
      {compareUrl && (
        <Link to={compareUrl} className="queue-comparison">
          <span>Since previous scan</span>
          <strong>
            {overview.new_since_last} new
            {overview.posture?.reintroduced_count
              ? ` (${overview.posture.reintroduced_count} returned)`
              : ''}
          </strong>
          <strong>{overview.fixed_since_last} no longer reported</strong>
          <span className="compare-link">
            Compare <span aria-hidden="true">→</span>
          </span>
        </Link>
      )}
      <div className="overview-evidence-grid">
        <OpenFindingsCard />
        {(categoryItems.length > 0 || showConfidence || owasp.length > 0) && (
          <div className="overview-signal-grid">
            {(categoryItems.length > 0 || showConfidence) && (
              <div className="overview-signal-stack">
                {categoryItems.length > 0 && (
                  <section className="card">
                    <h2 className="card-header">Issue categories</h2>
                    <HorizontalBarChart items={categoryItems} width={285} />
                  </section>
                )}
                {showConfidence && (
                  <section className="card">
                    <h2 className="card-header">Confidence distribution</h2>
                    <ConfidenceDistributionChart dist={confidence} />
                  </section>
                )}
              </div>
            )}
            {owasp.length > 0 && (
              <section className="card">
                <h2 className="card-header">OWASP Top 10 (2021)</h2>
                <OwaspChart buckets={owasp} />
              </section>
            )}
          </div>
        )}
      </div>

      <div className="overview-table-grid overview-support-grid">
        {languages.length > 0 && (
          <section className="card">
            <h2 className="card-header">Findings by language</h2>
            <LanguageHealthTable rows={languages} />
          </section>
        )}
        {topFiles.length > 0 && (
          <section className="card">
            <h2 className="card-header">Top affected files</h2>
            <WeightedTopFiles files={topFiles} scanRoot={health?.scan_root} />
          </section>
        )}
        {overview.top_rules.length > 0 && (
          <section className="card">
            <h2 className="card-header">Top rules</h2>
            <CompactTable
              items={overview.top_rules}
              nameLabel="Rule"
              countLabel="Findings"
              linkFor={(rule) =>
                `/findings?rule_id=${encodeURIComponent(rule.name)}`
              }
            />
          </section>
        )}
        {overview.top_directories.length > 0 && (
          <section className="card">
            <h2 className="card-header">Top directories</h2>
            <CompactTable
              items={overview.top_directories}
              nameLabel="Directory"
              countLabel="Findings"
              truncate
            />
          </section>
        )}
        {sinks.length > 0 && (
          <section className="card">
            <h2 className="card-header">Frequent sink calls</h2>
            <HotSinksList sinks={sinks} />
          </section>
        )}
        {overview.scanner_quality && (
          <section className="card">
            <h2 className="card-header">Analysis coverage</h2>
            <ScannerQualityPanel
              quality={overview.scanner_quality}
              crossFileRatio={overview.cross_file_ratio}
            />
          </section>
        )}
        {showHygiene && (
          <section className="card">
            <h2 className="card-header">Suppressions</h2>
            <SuppressionHygieneCard hygiene={hygiene} />
          </section>
        )}
      </div>
      {overview.backlog && <BacklogCard backlog={overview.backlog} />}
      {overview.recent_scans.length > 0 && (
        <section className="card overview-runs">
          <h2 className="card-header">Recent scans</h2>
          <RecentScansTable
            scans={overview.recent_scans}
            currentBaselineId={overview.baseline?.scan_id}
            onRowClick={(scan) => navigate(`/scans/${scan.id}`)}
            onPinBaseline={(id) => pinBaseline.mutate(id)}
          />
          {overview.baseline && (
            <BaselinePinControl
              baseline={overview.baseline}
              latestScanId={overview.latest_scan_id}
              onPin={(id) => pinBaseline.mutate(id)}
              onUnpin={() => unpinBaseline.mutate()}
              isPending={pinBaseline.isPending || unpinBaseline.isPending}
            />
          )}
        </section>
      )}
    </div>
  );
}

function OpenFindingsCard() {
  const { data, isLoading, error, refetch } = useFindings({
    status: 'open',
    sort_by: 'severity',
    sort_dir: 'asc',
    per_page: 5,
  });
  return (
    <section className="card overview-findings-card">
      <header className="overview-card-heading">
        <h2 className="card-header">Open findings</h2>
        <Link to="/findings?status=open&sort_by=severity&sort_dir=asc">
          View all <span aria-hidden="true">→</span>
        </Link>
      </header>
      {isLoading ? (
        <LoadingState message="Loading findings…" />
      ) : error ? (
        <ErrorState
          title="Could not load findings"
          error={error}
          onRetry={() => refetch()}
        />
      ) : data?.findings.length ? (
        <table className="overview-finding-table">
          <thead>
            <tr>
              <th>Finding</th>
              <th>Severity</th>
            </tr>
          </thead>
          <tbody>
            {data.findings.map((finding) => {
              const title = finding.message?.trim() || finding.rule_id;
              return (
                <tr key={findingPath(finding.index, finding)}>
                  <td>
                    <Link
                      className="finding-title"
                      title={title}
                      to={findingPath(finding.index, finding)}
                    >
                      {title}
                    </Link>
                    <code className="finding-location" title={finding.path}>
                      {sourcePath(
                        finding.path,
                        finding.scan_root ?? data.scan_root,
                      )}
                      :{finding.line}
                    </code>
                  </td>
                  <td>
                    <span
                      className={`badge badge-${finding.severity.toLowerCase()}`}
                    >
                      {finding.severity}
                    </span>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      ) : (
        <p className="overview-queue-empty">No open findings.</p>
      )}
    </section>
  );
}

// ── Sub-components ──────────────────────────────────────────────────────────

interface CompactTableProps {
  items: OverviewCount[];
  nameLabel: string;
  countLabel: string;
  truncate?: boolean;
  linkFor?: (item: OverviewCount) => string;
}

function CompactTable({
  items,
  nameLabel,
  countLabel,
  truncate,
  linkFor,
}: CompactTableProps) {
  if (!items || items.length === 0) {
    return (
      <div className="empty-state" style={{ padding: 16 }}>
        <p>No data</p>
      </div>
    );
  }

  return (
    <table>
      <thead>
        <tr>
          <th>{nameLabel}</th>
          <th>{countLabel}</th>
        </tr>
      </thead>
      <tbody>
        {items.map((item) => {
          const displayName = truncate ? truncPath(item.name, 45) : item.name;
          return (
            <tr key={item.name} title={item.name}>
              <td>
                {linkFor ? (
                  <Link to={linkFor(item)}>{displayName}</Link>
                ) : (
                  displayName
                )}
              </td>
              <td>{item.count}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

interface RecentScansTableProps {
  scans: ScanSummary[];
  currentBaselineId?: string;
  onRowClick: (scan: ScanSummary) => void;
  onPinBaseline?: (scanId: string) => void;
}

function RecentScansTable({
  scans,
  currentBaselineId,
  onRowClick,
  onPinBaseline,
}: RecentScansTableProps) {
  if (!scans || scans.length === 0) {
    return (
      <div className="empty-state" style={{ padding: 16 }}>
        <p>No scans yet</p>
      </div>
    );
  }

  return (
    <table>
      <thead>
        <tr>
          <th>Status</th>
          <th>Duration</th>
          <th>Findings</th>
          <th>Time</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        {scans.slice(0, 5).map((scan) => {
          const isBaseline = scan.id === currentBaselineId;
          const canPin =
            !isBaseline && onPinBaseline && scan.status === 'completed';
          return (
            <tr
              key={scan.id}
              className="clickable"
              onClick={() => onRowClick(scan)}
            >
              <td>
                <Link
                  to={`/scans/${scan.id}`}
                  onClick={(event) => event.stopPropagation()}
                >
                  <span className={`status-dot ${scan.status}`} /> {scan.status}
                </Link>
              </td>
              <td>
                {scan.duration_secs != null
                  ? `${scan.duration_secs.toFixed(1)}s`
                  : '-'}
              </td>
              <td>{scan.finding_count ?? '-'}</td>
              <td>
                {scan.started_at
                  ? new Date(scan.started_at).toLocaleString()
                  : '-'}
              </td>
              <td onClick={(e) => e.stopPropagation()}>
                {isBaseline ? (
                  <span className="baseline-label">baseline</span>
                ) : canPin ? (
                  <button
                    type="button"
                    className="baseline-action"
                    onClick={() => onPinBaseline!(scan.id)}
                  >
                    Pin
                  </button>
                ) : null}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
