import { Link, useNavigate } from 'react-router-dom';
import { useHealth } from '../api/queries/health';
import { useOverview, useOverviewTrends } from '../api/queries/overview';
import { usePinBaseline, useUnpinBaseline } from '../api/mutations/baseline';
import { LoadingState } from '../components/ui/LoadingState';
import { ErrorState } from '../components/ui/ErrorState';
import { HorizontalBarChart } from '../components/charts/HorizontalBarChart';
import { LineChart } from '../components/charts/LineChart';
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
import type { OverviewCount, ScanSummary, Insight } from '../api/types';
import { usePageTitle } from '../hooks/usePageTitle';

export function OverviewPage({ onStartScan }: { onStartScan: () => void }) {
  usePageTitle('Overview');
  const navigate = useNavigate();
  const { data: overview, isLoading, error, refetch } = useOverview();
  const { data: trends } = useOverviewTrends();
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

  const openSeverities = (['HIGH', 'MEDIUM', 'LOW'] as const)
    .map((level) => ({ level, count: overview.open_by_severity[level] ?? 0 }))
    .filter(({ count }) => count > 0);
  const openCount = openSeverities.reduce((sum, item) => sum + item.count, 0);
  const firstLevel = openSeverities[0]?.level;
  const queueUrl = (level: string) => `/findings?severity=${level}&status=open`;
  const compareUrl =
    overview.previous_scan_id && overview.latest_scan_id
      ? `/scans/compare/${overview.previous_scan_id}/${overview.latest_scan_id}`
      : undefined;

  const categoryItems = (overview.issue_categories || [])
    .slice(0, 8)
    .map((b) => ({ label: b.label, value: b.count, color: 'var(--accent)' }));

  const trendData = (trends || []).map((t) => ({
    label: t.timestamp,
    value: t.total,
  }));

  const hotSinks = overview.hot_sinks || [];
  const topFiles = overview.weighted_top_files ?? [];

  return (
    <div className="overview-page page-shell">
      <section className="overview-queue" aria-labelledby="queue-heading">
        <div>
          {overview.latest_scan_id && (
            <Link
              className="queue-scan"
              to={`/scans/${overview.latest_scan_id}`}
            >
              Latest scan
              {overview.latest_scan_at && (
                <>
                  {' '}
                  ·{' '}
                  <time dateTime={overview.latest_scan_at}>
                    {new Date(overview.latest_scan_at).toLocaleString(
                      undefined,
                      {
                        month: 'short',
                        day: 'numeric',
                        hour: 'numeric',
                        minute: '2-digit',
                      },
                    )}
                  </time>
                </>
              )}
            </Link>
          )}
          <h1 id="queue-heading">
            {openCount.toLocaleString()} open{' '}
            {openCount === 1 ? 'finding' : 'findings'}
          </h1>
        </div>
        {openSeverities.length > 1 && (
          <div className="queue-distribution">
            <div className="queue-meter" aria-hidden="true">
              {openSeverities.map(({ level, count }) => (
                <span
                  className={`severity-${level.toLowerCase()}`}
                  key={level}
                  style={{ flexGrow: count }}
                />
              ))}
            </div>
            <div className="queue-legend">
              {openSeverities.map(({ level, count }) => (
                <Link to={queueUrl(level)} key={level}>
                  <i
                    aria-hidden="true"
                    className={`severity-${level.toLowerCase()}`}
                  />
                  {count} {level.toLowerCase()}
                </Link>
              ))}
            </div>
          </div>
        )}
        {firstLevel ? (
          <Link className="btn btn-primary" to={queueUrl(firstLevel)}>
            Review {firstLevel.toLowerCase()} severity{' '}
            <span aria-hidden="true">→</span>
          </Link>
        ) : (
          <Link className="btn btn-sm" to="/findings">
            All findings <span aria-hidden="true">→</span>
          </Link>
        )}
      </section>
      {compareUrl && (
        <Link to={compareUrl} className="queue-comparison">
          <span>Since previous scan</span>
          <strong>{overview.new_since_last} new</strong>
          <strong>{overview.fixed_since_last} no longer reported</strong>
          <span className="compare-link">
            Compare <span aria-hidden="true">→</span>
          </span>
        </Link>
      )}
      <div className="overview-table-grid review-tables">
        {topFiles.length > 0 && (
          <section className="card">
            <h2 className="card-header">Top affected files</h2>
            <WeightedTopFiles files={topFiles} scanRoot={health?.scan_root} />
          </section>
        )}
        {trendData.length >= 2 && (
          <section className="card">
            <h2 className="card-header">Findings over time</h2>
            <LineChart points={trendData} height={160} />
          </section>
        )}
      </div>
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
      <details className="overview-analytics">
        <summary>Scan analytics</summary>
        {overview.health && (
          <HealthScoreCard
            health={overview.health}
            posture={overview.posture}
          />
        )}
        <div className="overview-distributions">
          <div className="card">
            <div className="card-header">Issue Categories</div>
            <HorizontalBarChart items={categoryItems} />
          </div>
          <div className="card">
            <div className="card-header">Confidence Distribution</div>
            {overview.confidence_distribution ? (
              <ConfidenceDistributionChart
                dist={overview.confidence_distribution}
              />
            ) : (
              <div className="empty-state" style={{ padding: 16 }}>
                <p>No data</p>
              </div>
            )}
          </div>
          <div className="card">
            <div className="card-header">OWASP Top 10 (2021)</div>
            {overview.owasp_buckets && overview.owasp_buckets.length > 0 ? (
              <OwaspChart buckets={overview.owasp_buckets} />
            ) : (
              <div className="empty-state" style={{ padding: 16 }}>
                <p>No OWASP-mapped findings.</p>
              </div>
            )}
          </div>
        </div>

        {/* Per-language + Top Files */}
        <div className="overview-table-grid">
          <div className="card">
            <div className="card-header">Per-Language Posture</div>
            <LanguageHealthTable rows={overview.language_health || []} />
          </div>
        </div>

        {/* Top Rules + Top Directories (or Hot Sinks when taint findings exist) */}
        <div className="overview-table-grid">
          <div className="card">
            <div className="card-header">Top Rules Triggered</div>
            <CompactTable
              items={overview.top_rules}
              nameLabel="Rule"
              countLabel="Findings"
            />
          </div>
          <div className="card">
            <div className="card-header">Top Directories</div>
            <CompactTable
              items={overview.top_directories}
              nameLabel="Directory"
              countLabel="Findings"
              truncate
            />
          </div>
        </div>

        {hotSinks.length > 0 && (
          <div className="overview-table-grid">
            <div className="card card-full">
              <div className="card-header">Hot Sinks (taint flow)</div>
              <HotSinksList sinks={hotSinks} />
            </div>
          </div>
        )}

        {overview.backlog && <BacklogCard backlog={overview.backlog} />}

        {/* Scanner Quality + Hygiene */}
        <div className="overview-table-grid">
          <div className="card">
            <div className="card-header">Scanner Quality</div>
            {overview.scanner_quality ? (
              <ScannerQualityPanel
                quality={overview.scanner_quality}
                crossFileRatio={overview.cross_file_ratio}
              />
            ) : (
              <div className="empty-state" style={{ padding: 16 }}>
                <p>No engine metrics available</p>
              </div>
            )}
          </div>
          <div className="card">
            <div className="card-header">Suppression Hygiene</div>
            {overview.suppression_hygiene ? (
              <SuppressionHygieneCard hygiene={overview.suppression_hygiene} />
            ) : (
              <div className="empty-state" style={{ padding: 16 }}>
                <p>No suppressions</p>
              </div>
            )}
          </div>
        </div>

        <div className="overview-table-grid">
          <div className="card">
            <div className="card-header">Insights</div>
            {overview.insights.length > 0 ? (
              <div className="insight-list">
                {overview.insights.map((insight, i) => (
                  <InsightCard key={i} insight={insight} />
                ))}
              </div>
            ) : (
              <div className="empty-state" style={{ padding: 16 }}>
                <p>Nothing to flag.</p>
              </div>
            )}
          </div>
        </div>
      </details>
    </div>
  );
}

// ── Sub-components ──────────────────────────────────────────────────────────

interface CompactTableProps {
  items: OverviewCount[];
  nameLabel: string;
  countLabel: string;
  truncate?: boolean;
  onRowClick?: (item: OverviewCount) => void;
}

function CompactTable({
  items,
  nameLabel,
  countLabel,
  truncate,
  onRowClick,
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
            <tr
              key={item.name}
              className={onRowClick ? 'clickable' : undefined}
              onClick={onRowClick ? () => onRowClick(item) : undefined}
              title={item.name}
            >
              <td>{displayName}</td>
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

interface InsightCardProps {
  insight: Insight;
}

function InsightCard({ insight }: InsightCardProps) {
  const navigate = useNavigate();

  return (
    <div className={`insight-card insight-${insight.severity}`}>
      <span>{insight.message}</span>
      {insight.action_url && (
        <a
          href={insight.action_url}
          className="nav-link-internal"
          onClick={(e) => {
            e.preventDefault();
            navigate(insight.action_url!);
          }}
        >
          View &rarr;
        </a>
      )}
    </div>
  );
}
