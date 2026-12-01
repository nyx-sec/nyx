import { Fragment, useState, type ReactNode } from 'react';
import { Navigate, useLocation, useParams } from 'react-router-dom';
import { findingPath, useFinding } from '../api/queries/findings';
import { usePageTitle } from '../hooks/usePageTitle';
import { highlightSyntax } from '../utils/syntaxHighlight';
import { parseNoteText } from '../utils/parseNote';
import { findingToMarkdown } from '../utils/findingMarkdown';
import { findingRemediation, findingTitle } from '../utils/findingPresentation';
import { CopyMarkdownButton } from '../components/CopyMarkdownButton';
import { FindingHistory } from '../components/data-display/FindingHistory';
import { VerdictBadge } from '../components/VerdictBadge';
import { StatusControl } from '../components/data-display/StatusControl';
import { RecordedEvidence } from '../components/data-display/RecordedEvidence';
import { FindingLink } from '../components/ui/FindingLink';
import {
  previewForFinding,
  sourcePath,
  type SourceLocation,
} from '../utils/sourceLocation';
import { CodeViewerModal } from '../modals/CodeViewerModal';
import type { FindingView, VerifyResult } from '../api/types';
import './FindingDetailPage.css';

function CodePreview({
  lines,
  startLine,
  highlightLine,
  language,
}: {
  lines: string[];
  startLine: number;
  highlightLine: number;
  language?: string;
}) {
  const lang = (language || '').toLowerCase();

  return (
    <div className="code-block">
      {lines.map((line, i) => {
        const lineNum = startLine + i;
        const isHighlight = lineNum === highlightLine;
        return (
          <div
            key={lineNum}
            className={`code-line${isHighlight ? ' highlight' : ''}`}
          >
            <span className="line-number">{lineNum}</span>
            <span
              className="line-content"
              dangerouslySetInnerHTML={{
                __html: highlightSyntax(line, lang),
              }}
            />
          </div>
        );
      })}
    </div>
  );
}

export function DynamicVerdictSection({ verdict }: { verdict: VerifyResult }) {
  const [copied, setCopied] = useState(false);
  const attempts = verdict.attempts ?? [];
  // The repro bundle is keyed by spec_hash (not finding_id) inside the Nyx
  // cache.  Rather than showing a path that may not match, surface the CLI
  // command that resolves and replays the newest matching bundle.
  const reproCmd = `nyx repro --finding ${verdict.finding_id}`;

  const copyCmd = () => {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(reproCmd).then(
      () => {
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      },
      () => {},
    );
  };

  return (
    <div className="dynamic-verdict-section">
      <div className="dynamic-verdict-badge-row">
        <VerdictBadge verdict={verdict} />
        {verdict.toolchain_match && (
          <span
            className="dynamic-toolchain-match"
            title={`Toolchain match: ${verdict.toolchain_match}`}
          >
            {verdict.toolchain_match === 'exact'
              ? 'exact toolchain'
              : 'approximate toolchain'}
          </span>
        )}
      </div>

      {verdict.status === 'Confirmed' && (
        <div className="repro-panel" data-testid="repro-panel">
          <div className="repro-cmd-row">
            <span className="repro-label">Reproduce:</span>
            <code className="repro-cmd">{reproCmd}</code>
            <button
              type="button"
              className="btn btn-sm repro-copy-btn"
              onClick={copyCmd}
            >
              {copied ? 'Copied!' : 'Copy'}
            </button>
          </div>
        </div>
      )}

      {(verdict.reason || verdict.inconclusive_reason || verdict.detail) && (
        <div className="dynamic-verdict-detail">
          {verdict.reason && (
            <div>
              <strong>Reason:</strong> {verdict.reason}
            </div>
          )}
          {verdict.inconclusive_reason && (
            <div>
              <strong>Inconclusive reason:</strong>{' '}
              {verdict.inconclusive_reason}
            </div>
          )}
          {verdict.detail && (
            <div className="dynamic-verdict-detail-text">{verdict.detail}</div>
          )}
        </div>
      )}

      {attempts.length > 0 && (
        <div className="dynamic-attempts">
          <strong>Payload attempts:</strong>
          <ul className="dynamic-attempt-list">
            {attempts.map((a, i) => (
              <li
                key={i}
                className={`attempt-row ${a.triggered ? 'triggered' : ''}`}
              >
                <code>{a.payload_label}</code>
                <span className="attempt-outcome">
                  {a.triggered
                    ? 'triggered'
                    : a.timed_out
                      ? 'timeout'
                      : 'no hit'}
                </span>
                {a.exit_code != null && (
                  <span className="attempt-exit-code">exit {a.exit_code}</span>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function AnalysisDetails({
  finding: f,
  openLocation,
}: {
  finding: FindingView;
  openLocation: (location: SourceLocation) => void;
}) {
  const ev = f.evidence;
  const dynamic = ev?.dynamic_verdict ?? f.dynamic_verdict;
  const metadata: [string, ReactNode][] = [
    ['Rule', <code>{f.rule_id}</code>],
    ['Category', f.category],
    ['Language', f.language],
    ['Static confidence', f.confidence],
    ['Queue priority', f.rank_score],
    ['Symbolic check', ev?.symbolic?.verdict],
    [
      'Runtime verification',
      dynamic ? (
        <DynamicVerdictSection verdict={dynamic} />
      ) : (
        'No recorded result'
      ),
    ],
  ];
  const notes = [...new Set((ev?.notes ?? []).map(parseNoteText))];
  return (
    <details className="finding-disclosure">
      <summary>Analysis details</summary>
      <div className="finding-disclosure-body">
        <dl className="finding-facts">
          {metadata
            .filter(([, value]) => value != null && value !== '')
            .map(([name, value]) => (
              <Fragment key={name}>
                <dt>{name}</dt>
                <dd>{value}</dd>
              </Fragment>
            ))}
          {(['guards', 'sanitizers'] as const).map((kind) =>
            ev?.[kind]?.map((span, i) => (
              <Fragment key={kind + i}>
                <dt>
                  {kind === 'guards' ? 'Recorded guard' : 'Recorded sanitizer'}
                </dt>
                <dd>
                  <button
                    className="finding-location-link"
                    onClick={() => openLocation(span)}
                  >
                    {sourcePath(span.path, f.scan_root)}:{span.line}:{span.col}
                  </button>
                  {span.snippet && (
                    <code className="finding-fact-code">{span.snippet}</code>
                  )}
                </dd>
              </Fragment>
            )),
          )}
          {f.labels
            ?.filter(
              ([name]) =>
                !(
                  (name.toLowerCase() === 'source' && ev?.source) ||
                  (name.toLowerCase() === 'sink' && ev?.sink)
                ),
            )
            .map(([name, value], i) => (
              <Fragment key={i}>
                <dt>{name}</dt>
                <dd>{value}</dd>
              </Fragment>
            ))}
        </dl>
        {!!ev?.confidence_limiters?.length && (
          <>
            <h3>Confidence limits</h3>
            <ul>
              {ev.confidence_limiters.map((v, i) => (
                <li key={i}>{v}</li>
              ))}
            </ul>
          </>
        )}
        {!!f.rank_reason?.length && (
          <>
            <h3>Priority factors</h3>
            <dl className="finding-facts">
              {f.rank_reason.map(([name, value], i) => (
                <Fragment key={i}>
                  <dt>{name.replace(/_/g, ' ')}</dt>
                  <dd>{value}</dd>
                </Fragment>
              ))}
            </dl>
          </>
        )}
        {!!notes.length && (
          <>
            <h3>Scan notes</h3>
            <ul>
              {notes.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          </>
        )}
        {f.message && f.message.trim().split('\n')[0] !== findingTitle(f) && (
          <>
            <h3>Diagnostic</h3>
            <p>{f.message}</p>
          </>
        )}
        {ev?.explanation &&
          ev.explanation !== f.message &&
          ev.explanation.trim().split('\n')[0] !== findingTitle(f) && (
            <>
              <h3>Scanner explanation</h3>
              <p>{ev.explanation}</p>
            </>
          )}
      </div>
    </details>
  );
}

function FindingReport({ finding: f }: { finding: FindingView }) {
  const [location, setLocation] = useState<SourceLocation | null>(null);
  const preview = previewForFinding(f);
  const fix = findingRemediation(f);
  const title = findingTitle(f);
  const message = f.message?.trim() || f.evidence?.explanation?.trim();
  const rest = message?.startsWith(title + '\n')
    ? message.slice(title.length).trim()
    : '';
  const path = sourcePath(f.path, f.scan_root);
  return (
    <article className="detail-panel finding-detail page-shell">
      <header className="finding-review-header">
        <div className="finding-review-title">
          <span
            className={`severity-pill severity-pill-${f.severity.toLowerCase()}`}
          >
            {f.severity}
          </span>
          <h1>{title}</h1>
          <CopyMarkdownButton
            iconOnly
            title="Copy as markdown"
            getMarkdown={() => findingToMarkdown(f)}
          />
        </div>
        <button
          type="button"
          className="finding-location-link"
          disabled={!path || f.line < 1}
          title="Open source"
          onClick={() => setLocation(f)}
        >
          {path}:{f.line}:{f.col}
        </button>
        {rest && <p className="finding-diagnostic">{rest}</p>}
        <StatusControl finding={f} />
      </header>

      <RecordedEvidence finding={f} onOpenLocation={setLocation} />
      {fix && (
        <section className="finding-fix">
          <h2>How to fix</h2>
          <p>{fix}</p>
        </section>
      )}
      {f.target_id && f.scan_id && <FindingHistory finding={f} />}
      <AnalysisDetails finding={f} openLocation={setLocation} />
      {!!f.related_findings?.length && (
        <details className="finding-disclosure">
          <summary>
            Related findings <span>{f.related_findings.length}</span>
          </summary>
          <ul className="finding-related-list">
            {f.related_findings.map((r) => {
              const relatedPath = sourcePath(r.path, f.scan_root);
              const why = [
                relatedPath === path && 'Same file',
                r.rule_id === f.rule_id && 'Same rule',
              ]
                .filter(Boolean)
                .join(' · ');
              return (
                <li key={r.index}>
                  <FindingLink to={findingPath(r.index, f)}>
                    <span
                      className={`severity-pill severity-pill-${r.severity.toLowerCase()}`}
                    >
                      {r.severity}
                    </span>
                    <span className="related-identity">
                      <strong>
                        {r.message?.trim().split('\n')[0] || r.rule_id}
                      </strong>
                      <code>
                        {relatedPath}:{r.line}
                      </code>
                    </span>
                    <span className="related-reason">{why}</span>
                  </FindingLink>
                </li>
              );
            })}
          </ul>
        </details>
      )}
      {preview && (
        <details className="finding-disclosure">
          <summary>
            {preview.saved ? 'Saved snippet' : 'Working tree preview'}
          </summary>
          <CodePreview
            lines={preview.context.lines}
            startLine={preview.context.start_line}
            highlightLine={preview.context.highlight_line}
            language={f.language}
          />
        </details>
      )}
      {location && (
        <CodeViewerModal
          location={location}
          onClose={() => setLocation(null)}
          finding={f}
        />
      )}
    </article>
  );
}

export function FindingDetailPage() {
  const { id, targetId, scanId } = useParams();
  const location = useLocation();
  const {
    data: finding,
    isFetching,
    isLoading,
    isError,
    error,
  } = useFinding(id ?? '', { target_id: targetId, scan_id: scanId });
  usePageTitle(
    finding
      ? `${findingTitle(finding)} · ${finding.path}:${finding.line}`
      : 'Finding',
  );
  if (isLoading || (!targetId && isFetching))
    return <div className="loading">Loading finding…</div>;
  if (isError || !finding)
    return (
      <div className="error-state">
        <h3>Finding not found</h3>
        <p>{error instanceof Error ? error.message : 'Finding unavailable'}</p>
      </div>
    );
  if (!targetId && finding.target_id && finding.scan_id)
    return (
      <Navigate
        to={findingPath(finding.index, finding)}
        state={location.state}
        replace
      />
    );
  return (
    <FindingReport
      key={JSON.stringify([
        finding.target_id,
        finding.scan_id,
        finding.index,
        finding.fingerprint,
      ])}
      finding={finding}
    />
  );
}
