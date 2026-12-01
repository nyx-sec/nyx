import type { ReactNode } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import type {
  HealthScore,
  BacklogStats,
  ConfidenceDistribution,
  ScannerQuality,
  HotSink,
  OwaspBucket,
  LanguageHealth,
  SuppressionHygiene,
  BaselineInfo,
  WeightedFile,
  OverviewCount,
} from '../../api/types';
import { sourcePath } from '../../utils/sourceLocation';
import { truncPath } from '../../utils/truncPath';

// ── HealthScoreCard ─────────────────────────────────────────────────────────

export function HealthScoreCard({
  health,
  total,
}: {
  health?: HealthScore;
  total: number;
}) {
  const grade = health?.grade.toLowerCase();
  const hasAdjustments =
    health &&
    health.components.length > 0 &&
    health.components.every((factor) => typeof factor.adjustment === 'number');
  return (
    <section
      className="card health-card overview-health"
      aria-labelledby="health-title"
      data-grade={grade}
    >
      <h1 id="health-title" className="health-eyebrow">
        Health score
      </h1>
      <div className="health-headline">
        {health && (
          <div
            className={`health-grade-block grade-${grade}`}
            aria-label={`Grade ${health.grade}`}
          >
            <span className="health-grade-letter">{health.grade}</span>
          </div>
        )}
        <div className="health-headline-text">
          {health ? (
            <div className="health-summary">
              <span className="health-number">{health.score}</span>
              <span className="health-of">/ 100</span>
            </div>
          ) : (
            <span className="health-no-score">
              {total === 0 ? 'No scanned files recorded' : 'Score unavailable'}
            </span>
          )}
          <Link to="/findings" className="health-finding-count">
            {total.toLocaleString()} {total === 1 ? 'finding' : 'findings'}
          </Link>
        </div>
        {hasAdjustments && (
          <div
            className="health-components"
            role="group"
            aria-labelledby="factor-title"
          >
            <div className="health-factor-title" id="factor-title">
              Score after each factor
            </div>
            {health.components.map((factor) => (
              <div className="health-component" key={factor.label}>
                <span className="health-component-label">{factor.label}</span>
                <div className="health-component-bar-track" aria-hidden="true">
                  <div
                    className="health-component-fill"
                    style={{ width: `${factor.score}%` }}
                  />
                </div>
                <span className="health-component-score">{factor.score}</span>
              </div>
            ))}
          </div>
        )}
      </div>
      {hasAdjustments && (
        <details className="overview-score-details">
          <summary>Score details</summary>
          <dl>
            <div>
              <dt>Starting score</dt>
              <dd>100</dd>
            </div>
            {health.components.map((factor) => (
              <div key={factor.label}>
                <dt>
                  {factor.label}
                  <small>{factor.detail}</small>
                </dt>
                <dd>
                  {(factor.adjustment ?? 0).toLocaleString(undefined, {
                    signDisplay: 'exceptZero',
                  })}
                </dd>
              </div>
            ))}
            <div>
              <dt>Health score</dt>
              <dd>{health.score}</dd>
            </div>
          </dl>
        </details>
      )}
    </section>
  );
}

// ── BacklogCard ────────────────────────────────────────────────────────────

export function BacklogCard({ backlog }: { backlog: BacklogStats }) {
  const total = backlog.age_buckets.reduce((s, b) => s + b.count, 0);
  const noHistory =
    backlog.oldest_open_days == null && backlog.age_buckets.length === 0;
  if (noHistory) {
    return null;
  }
  return (
    <div className="card backlog-card">
      <div className="card-header">Backlog Age</div>
      <div className="backlog-body">
        <div className="backlog-stat">
          <div className="backlog-stat-value">
            {backlog.oldest_open_days != null
              ? `${backlog.oldest_open_days}d`
              : '–'}
          </div>
          <div className="backlog-stat-label">Oldest open</div>
        </div>
        <div className="backlog-stat">
          <div className="backlog-stat-value">
            {backlog.median_age_days != null
              ? `${backlog.median_age_days}d`
              : '–'}
          </div>
          <div className="backlog-stat-label">Median age</div>
        </div>
        <div className="backlog-stat">
          <div className="backlog-stat-value">{backlog.stale_count}</div>
          <div className="backlog-stat-label">Older than 30 days</div>
        </div>
        {total > 0 && (
          <div className="backlog-bucket">
            <BucketBar buckets={backlog.age_buckets} />
          </div>
        )}
      </div>
    </div>
  );
}

function BucketBar({ buckets }: { buckets: OverviewCount[] }) {
  const total = buckets.reduce((s, b) => s + b.count, 0);
  if (total === 0) return null;
  const colors = [
    'var(--accent)',
    'var(--green)',
    'var(--amber)',
    'var(--red)',
    'var(--muted)',
  ];
  return (
    <div
      className="bucket-bar"
      title={buckets.map((b) => `${b.name}: ${b.count}`).join(' · ')}
    >
      {buckets.map((b, i) => (
        <div
          key={b.name}
          className="bucket-segment"
          style={{
            width: `${(b.count / total) * 100}%`,
            background: colors[i] || 'var(--accent)',
          }}
        />
      ))}
    </div>
  );
}

// ── ConfidenceDistributionChart ────────────────────────────────────────────

export function ConfidenceDistributionChart({
  dist,
}: {
  dist: ConfidenceDistribution;
}) {
  const total = dist.high + dist.medium + dist.low + dist.none;
  if (total === 0) {
    return (
      <div className="empty-state">
        <p>No data</p>
      </div>
    );
  }
  const segments = [
    { label: 'High', value: dist.high, color: 'var(--green)' },
    { label: 'Medium', value: dist.medium, color: 'var(--amber)' },
    { label: 'Low', value: dist.low, color: 'var(--muted)' },
    { label: 'None', value: dist.none, color: 'var(--subtle)' },
  ];
  return (
    <div className="confidence-dist">
      <div className="confidence-bar">
        {segments.map((s) =>
          s.value > 0 ? (
            <div
              key={s.label}
              className="confidence-segment"
              style={{
                width: `${(s.value / total) * 100}%`,
                background: s.color,
              }}
              title={`${s.label}: ${s.value}`}
            />
          ) : null,
        )}
      </div>
      <div className="confidence-legend">
        {segments.map((s) => (
          <div key={s.label} className="confidence-legend-item">
            <span
              className="confidence-swatch"
              style={{ background: s.color }}
            />
            <span>{s.label}</span>
            <span className="confidence-count">{s.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── ScannerQualityPanel ────────────────────────────────────────────────────

export function ScannerQualityPanel({
  quality,
  crossFileRatio,
}: {
  quality: ScannerQuality;
  crossFileRatio?: number;
}) {
  const symexAttempted = Object.entries(quality.symex_breakdown || {})
    .filter(([k]) => k !== 'not_attempted')
    .reduce((s, [, v]) => s + v, 0);
  const symexTotal = Object.values(quality.symex_breakdown || {}).reduce(
    (s, v) => s + v,
    0,
  );
  const dynamic = quality.dynamic_verification ?? {
    total: 0,
    confirmed: 0,
    partially_confirmed: 0,
    not_confirmed: 0,
    inconclusive: 0,
    unsupported: 0,
  };
  const dynamicDetail =
    dynamic.total > 0
      ? `${dynamic.total.toLocaleString()} verdicts · ${dynamic.partially_confirmed.toLocaleString()} partially confirmed · ${dynamic.not_confirmed.toLocaleString()} not confirmed · ${dynamic.inconclusive.toLocaleString()} inconclusive · ${dynamic.unsupported.toLocaleString()} unsupported`
      : undefined;

  const groups = [
    {
      title: 'Scan scope',
      metrics: [
        {
          label: 'Files',
          hint: 'Files the scanner saw on this run.',
          value: quality.files_scanned.toLocaleString(),
          detail: quality.files_skipped
            ? `${quality.files_skipped.toLocaleString()} with cached summaries`
            : undefined,
        },
        {
          label: 'Functions analyzed',
          hint: 'Function bodies the call graph saw.',
          value: quality.functions_analyzed.toLocaleString(),
          detail: quality.functions_analyzed > 0 && (
            <Link to="/explorer?panel=symbols">
              Browse functions <span aria-hidden="true">→</span>
            </Link>
          ),
        },
      ],
    },
    {
      title: 'Flow analysis',
      metrics: [
        {
          label: 'Call edges resolved',
          hint: 'Share of call sites that the scanner resolved to a known callee. The remainder are typically external/library calls.',
          value: `${(quality.call_resolution_rate * 100).toFixed(1)}%`,
          detail:
            quality.unresolved_calls > 0
              ? `${quality.unresolved_calls.toLocaleString()} unresolved`
              : undefined,
        },
        {
          label: 'Cross-file flows',
          hint: 'Findings whose taint path crosses a file boundary.',
          value:
            crossFileRatio != null
              ? `${(crossFileRatio * 100).toFixed(1)}%`
              : '0%',
          detail: 'of findings',
        },
      ],
    },
    {
      title: 'Verification',
      metrics: [
        {
          label: 'Symbolic verification',
          hint: 'Taint findings the symbolic engine attempted to verify (confirmed, infeasible, or inconclusive).',
          value:
            symexTotal > 0
              ? `${(quality.symex_verified_rate * 100).toFixed(1)}%`
              : 'n/a',
          detail:
            symexTotal > 0
              ? `${symexAttempted} of ${symexTotal} taint findings`
              : 'no taint findings',
        },
        {
          label: 'Dynamic verification',
          hint: 'Findings re-run in generated harnesses against the dynamic payload corpus.',
          value:
            dynamic.total > 0
              ? `${dynamic.confirmed.toLocaleString()} confirmed`
              : 'No verdicts',
          detail: dynamicDetail,
        },
      ],
    },
  ];

  return (
    <div className="coverage-groups">
      {groups.map(({ title, metrics }) => (
        <div className="coverage-group" key={title}>
          <h3>{title}</h3>
          <dl>
            {metrics.map(({ label, hint, value, detail }) => (
              <div key={label}>
                <dt className="kv-label" title={hint}>
                  {label}
                </dt>
                <dd className="kv-value">
                  <span className="kv-number">{value}</span>
                  {detail && <span className="kv-detail">{detail}</span>}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      ))}
    </div>
  );
}

// ── HotSinksList ───────────────────────────────────────────────────────────

export function HotSinksList({ sinks }: { sinks: HotSink[] }) {
  if (!sinks.length) {
    return (
      <div className="empty-state">
        <p>No data</p>
      </div>
    );
  }
  return (
    <table>
      <thead>
        <tr>
          <th>Sink</th>
          <th>Findings</th>
        </tr>
      </thead>
      <tbody>
        {sinks.map((s) => (
          <tr key={s.callee} title={s.callee}>
            <td className="font-mono">{s.callee}</td>
            <td>{s.count}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// ── OwaspChart ─────────────────────────────────────────────────────────────

export function OwaspChart({ buckets }: { buckets: OwaspBucket[] }) {
  if (!buckets.length) {
    return (
      <div className="empty-state">
        <p>No data</p>
      </div>
    );
  }
  const max = Math.max(...buckets.map((b) => b.count), 1);
  return (
    <ul className="owasp-list">
      {buckets.map((b) => (
        <li key={b.code} className="owasp-row" title={b.label}>
          <span className="owasp-code">{b.code}</span>
          <span className="owasp-label">{b.label}</span>
          <div className="owasp-bar">
            <div
              className="owasp-fill"
              style={{ width: `${(b.count / max) * 100}%` }}
            />
          </div>
          <span className="owasp-count">{b.count}</span>
        </li>
      ))}
    </ul>
  );
}

// ── Top affected files ─────────────────────────────────────────────────────

function distinguishingDirectory(path: string, peers: string[]): string {
  const parts = path.split('/');
  for (let start = parts.length - 2; start >= 0; start--) {
    const suffix = parts.slice(start).join('/');
    if (!peers.some((peer) => peer === suffix || peer.endsWith('/' + suffix))) {
      return parts.slice(start, -1).join('/');
    }
  }
  return parts.slice(0, -1).join('/') || '.';
}

export function FileOverviewCards({
  files,
  scanRoot,
  children,
}: {
  files: WeightedFile[];
  scanRoot?: string;
  children: ReactNode;
}) {
  if (!files.length) return <>{children}</>;

  const rows = files.map((file) => {
    const path = sourcePath(file.name, scanRoot);
    const name = path.slice(path.lastIndexOf('/') + 1);
    return { file, path, name };
  });
  // A compact desktop card has room for about 24 monospace characters
  // alongside the severity and score columns.
  const wide = rows.length > 5 || rows.some(({ name }) => name.length > 24);

  return (
    <div className={wide ? 'overview-file-group wide' : 'overview-file-group'}>
      <section className="card overview-files-card">
        <h2 className="card-header">Top affected files</h2>
        <table className="overview-files-table">
          <colgroup>
            <col />
            <col className="files-severity-col" />
            <col className="files-score-col" />
          </colgroup>
          <thead>
            <tr>
              <th>File</th>
              <th>Severity</th>
              <th>Score</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ file, path, name }) => {
              const peers = rows
                .filter((other) => other.name === name && other.path !== path)
                .map((other) => other.path);
              const tail = Array.from(name).slice(-10).join('');
              return (
                <tr key={file.name}>
                  <td>
                    <Link
                      className="top-file-link"
                      aria-label={path}
                      data-path={path}
                      to={`/findings?search=${encodeURIComponent(file.name)}`}
                    >
                      <span className="top-file-name" dir="ltr">
                        <span>{name.slice(0, name.length - tail.length)}</span>
                        <span>{tail}</span>
                      </span>
                      {peers.length > 0 && (
                        <small className="top-file-directory">
                          {distinguishingDirectory(path, peers)}
                        </small>
                      )}
                    </Link>
                  </td>
                  <td>
                    <SeverityStack
                      high={file.high}
                      medium={file.medium}
                      low={file.low}
                    />
                  </td>
                  <td className="font-mono">{file.score}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </section>
      {children}
    </div>
  );
}

function SeverityStack({
  high,
  medium,
  low,
}: {
  high: number;
  medium: number;
  low: number;
}) {
  const total = high + medium + low;
  if (total === 0) return null;
  return (
    <div
      className="severity-stack"
      role="img"
      aria-label={`${high} High · ${medium} Medium · ${low} Low`}
      title={`${high} High · ${medium} Medium · ${low} Low`}
    >
      {high > 0 && (
        <div
          className="sev-segment sev-high"
          style={{ width: `${(high / total) * 100}%` }}
        >
          {high}
        </div>
      )}
      {medium > 0 && (
        <div
          className="sev-segment sev-medium"
          style={{ width: `${(medium / total) * 100}%` }}
        >
          {medium}
        </div>
      )}
      {low > 0 && (
        <div
          className="sev-segment sev-low"
          style={{ width: `${(low / total) * 100}%` }}
        >
          {low}
        </div>
      )}
    </div>
  );
}

// ── LanguageHealthTable ────────────────────────────────────────────────────

export function LanguageHealthTable({ rows }: { rows: LanguageHealth[] }) {
  if (!rows.length) {
    return (
      <div className="empty-state">
        <p>No data</p>
      </div>
    );
  }
  return (
    <table>
      <thead>
        <tr>
          <th>Language</th>
          <th>Findings</th>
          <th>Severity</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.language}>
            <td>{r.language}</td>
            <td>{r.findings}</td>
            <td>
              <SeverityStack high={r.high} medium={r.medium} low={r.low} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// ── SuppressionHygieneCard ─────────────────────────────────────────────────

export function SuppressionHygieneCard({
  hygiene,
}: {
  hygiene: SuppressionHygiene;
}) {
  const total =
    hygiene.fingerprint_level +
    hygiene.rule_level +
    hygiene.file_level +
    hygiene.rule_in_file_level;
  const blanket =
    hygiene.rule_level + hygiene.file_level + hygiene.rule_in_file_level;
  const blanketDisplay =
    total > 0 ? `${(hygiene.blanket_rate * 100).toFixed(0)}%` : 'n/a';
  const blanketDetail =
    total > 0
      ? `${blanket} of ${total} suppressions are not pinned to a specific finding`
      : 'No suppressions yet';
  return (
    <dl className="kv-list">
      <div className="kv-row kv-row-emphasis">
        <dt
          className="kv-label"
          title="Share of suppressions that are not pinned to a specific finding fingerprint. Lower is better because triage is decisive rather than blanket-silencing whole rules or files."
        >
          Blanket rate
          <span className="kv-hint">Lower is better</span>
        </dt>
        <dd className="kv-value">
          <div className="kv-number">{blanketDisplay}</div>
          <div className="kv-detail">{blanketDetail}</div>
        </dd>
      </div>
      <div className="kv-row">
        <dt
          className="kv-label"
          title="Suppressions that target one specific finding by its fingerprint. Most precise."
        >
          By fingerprint
          <span className="kv-hint">Most specific</span>
        </dt>
        <dd className="kv-value">
          <div className="kv-number">{hygiene.fingerprint_level}</div>
        </dd>
      </div>
      <div className="kv-row">
        <dt
          className="kv-label"
          title="Suppressions that silence a rule only inside a specific file."
        >
          By rule in a file
        </dt>
        <dd className="kv-value">
          <div className="kv-number">{hygiene.rule_in_file_level}</div>
        </dd>
      </div>
      <div className="kv-row">
        <dt
          className="kv-label"
          title="Suppressions that silence an entire rule across the project."
        >
          By rule
        </dt>
        <dd className="kv-value">
          <div className="kv-number">{hygiene.rule_level}</div>
        </dd>
      </div>
      <div className="kv-row">
        <dt
          className="kv-label"
          title="Suppressions that silence everything in a file."
        >
          By file
          <span className="kv-hint">Least specific</span>
        </dt>
        <dd className="kv-value">
          <div className="kv-number">{hygiene.file_level}</div>
        </dd>
      </div>
    </dl>
  );
}

// ── BaselinePinControl ─────────────────────────────────────────────────────

interface BaselinePinControlProps {
  baseline?: BaselineInfo;
  latestScanId?: string;
  onPin: (scanId: string) => void;
  onUnpin: () => void;
  isPending: boolean;
}

export function BaselinePinControl({
  baseline,
  latestScanId,
  onPin,
  onUnpin,
  isPending,
}: BaselinePinControlProps) {
  const navigate = useNavigate();
  if (baseline) {
    const net = baseline.drift_new - baseline.drift_fixed;
    const driftClass =
      net > 0
        ? 'baseline-drift-bad'
        : net < 0
          ? 'baseline-drift-good'
          : 'baseline-drift-flat';
    return (
      <div className="baseline-strip">
        <span className="baseline-label">Baseline:</span>
        <button
          type="button"
          className="baseline-link"
          onClick={() => navigate(`/scans/${baseline.scan_id}`)}
        >
          {baseline.started_at
            ? new Date(baseline.started_at).toLocaleDateString()
            : baseline.scan_id.slice(0, 8)}
        </button>
        <span className={driftClass}>
          drift: +{baseline.drift_new} new / -{baseline.drift_fixed} fixed (
          {net >= 0 ? '+' : ''}
          {net})
        </span>
        <button
          type="button"
          className="baseline-action"
          onClick={onUnpin}
          disabled={isPending}
        >
          Unpin
        </button>
      </div>
    );
  }
  if (!latestScanId) return null;
  return (
    <div className="baseline-strip baseline-strip-empty">
      <span className="baseline-label">No baseline pinned.</span>
      <button
        type="button"
        className="baseline-action"
        onClick={() => onPin(latestScanId)}
        disabled={isPending}
      >
        Pin latest scan as baseline
      </button>
    </div>
  );
}
