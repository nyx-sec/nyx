import { useEffect, useRef } from 'react';
import { useQuery } from '@tanstack/react-query';
import { apiGet } from '../../api/client';
import { highlightSyntax } from '../../utils/syntaxHighlight';
import type { FileResponse, ExplorerFinding } from '../../api/types';

import {
  matchesRecordedTrace,
  type FileHighlights,
} from '../../utils/sourceLocation';

interface CodeViewerProps {
  filePath: string;
  showSourceVersion?: boolean;
  targetId?: string;
  findings?: ExplorerFinding[];
  highlights?: FileHighlights;
  highlightLine?: number;
  scrollRequestKey?: string;
  language?: string;
  className?: string;
  initialScrollTop?: number;
  onScrollPositionChange?: (scrollTop: number) => void;
}

export function CodeViewer({
  filePath,
  showSourceVersion,
  targetId,
  findings,
  highlights,
  highlightLine,
  scrollRequestKey,
  language,
  className,
  initialScrollTop,
  onScrollPositionChange,
}: CodeViewerProps) {
  const bodyRef = useRef<HTMLDivElement>(null);

  const {
    data: fileData,
    isLoading,
    isFetching,
    error,
  } = useQuery({
    queryKey: ['files', targetId, filePath],
    queryFn: ({ signal }) => {
      const params = new URLSearchParams({ path: filePath });
      if (targetId) params.set('target_id', targetId);
      return apiGet<FileResponse>(`/files?${params}`, signal);
    },
    enabled: !!filePath,
    staleTime: highlights?.trace ? 0 : 5 * 60_000,
    ...(highlights?.trace && { retry: false }),
  });

  const trace = highlights?.trace;
  const saved =
    !!trace &&
    (!!error ||
      (fileData &&
        !matchesRecordedTrace(
          trace,
          fileData,
          (line) => fileData.lines[line - 1]?.content,
        )));
  const loading = isLoading || (!!trace && isFetching);
  const scrollTarget = highlightLine ?? highlights?.findingLine;

  useEffect(() => {
    if (loading || !scrollTarget || !bodyRef.current) return;
    const timer = requestAnimationFrame(() => {
      const target = bodyRef.current?.querySelector(
        `[data-line="${scrollTarget}"]`,
      );
      if (target)
        target.scrollIntoView({ block: 'center', behavior: 'smooth' });
    });
    return () => cancelAnimationFrame(timer);
  }, [filePath, fileData, scrollTarget, scrollRequestKey, loading, saved]);

  useEffect(() => {
    if (
      !fileData ||
      scrollTarget ||
      initialScrollTop == null ||
      !bodyRef.current
    ) {
      return;
    }

    const timer = requestAnimationFrame(() => {
      if (bodyRef.current) {
        bodyRef.current.scrollTop = initialScrollTop;
      }
    });

    return () => cancelAnimationFrame(timer);
  }, [fileData, initialScrollTop, scrollTarget]);

  // Build a set of finding lines for gutter markers
  const findingsByLine = new Map<number, ExplorerFinding>();
  if (findings) {
    for (const f of findings) {
      // Keep the highest severity per line
      const existing = findingsByLine.get(f.line);
      if (
        !existing ||
        severityRank(f.severity) > severityRank(existing.severity)
      ) {
        findingsByLine.set(f.line, f);
      }
    }
  }

  const lang = (fileData?.language || language || '').toLowerCase();

  if (loading) {
    return (
      <div className={className} style={{ padding: 40, textAlign: 'center' }}>
        Loading file...
      </div>
    );
  }

  if (saved && trace) {
    const lines = [
      ...new Map(trace.snippets.map((s) => [s.line, s.text])).entries(),
    ].sort(([a], [b]) => a - b);
    return (
      <div className={`code-viewer-body ${className || ''}`} ref={bodyRef}>
        <div className="explorer-inline-notice">
          {lines.length
            ? 'Saved at scan time'
            : 'No source snippet saved for this file.'}
        </div>
        {lines.map(([line, text]) => (
          <div
            key={line}
            className="code-line"
            data-line={line}
            aria-current={line === scrollTarget ? 'location' : undefined}
          >
            <span className="line-gutter" />
            <span className="line-number">{line}</span>
            <code className="line-content">{text}</code>
          </div>
        ))}
      </div>
    );
  }

  if (error) {
    return (
      <div className={className}>
        <div className="error-state" style={{ padding: 40 }}>
          <p>
            Could not load file:{' '}
            {error instanceof Error ? error.message : 'Unknown error'}
          </p>
        </div>
      </div>
    );
  }

  if (!fileData) return null;

  return (
    <div
      className={`code-viewer-body ${className || ''}`}
      ref={bodyRef}
      onScroll={(event) =>
        onScrollPositionChange?.(event.currentTarget.scrollTop)
      }
    >
      {showSourceVersion && (
        <div className="explorer-inline-notice">Working tree</div>
      )}
      {scrollTarget != null && scrollTarget > fileData.total_lines && (
        <div className="explorer-inline-notice">
          Line {scrollTarget} is outside the current file (
          {fileData.total_lines} lines).
        </div>
      )}
      {fileData.lines.map((l) => {
        let cls = 'code-line';
        if (l.number === highlights?.sourceLine) cls += ' highlight-source';
        else if (l.number === highlights?.sinkLine) cls += ' highlight-sink';
        else if (
          l.number === highlights?.findingLine ||
          l.number === highlightLine
        )
          cls += ' highlight-finding';
        else if (highlights?.flowLines?.has(l.number)) cls += ' highlight-flow';

        const gutterFinding = findingsByLine.get(l.number);

        return (
          <div
            key={l.number}
            className={cls}
            data-line={l.number}
            aria-current={l.number === scrollTarget ? 'location' : undefined}
          >
            <span className="line-gutter">
              {gutterFinding ? (
                <span
                  className={`gutter-marker sev-${gutterFinding.severity.toLowerCase()}`}
                  title={`${gutterFinding.rule_id}: ${gutterFinding.message || gutterFinding.category}`}
                />
              ) : (
                <span className="gutter-marker-spacer" />
              )}
            </span>
            <span className="line-number">{l.number}</span>
            <span
              className="line-content"
              dangerouslySetInnerHTML={{
                __html: highlightSyntax(l.content, lang),
              }}
            />
          </div>
        );
      })}
    </div>
  );
}

function severityRank(s: string): number {
  switch (s.toUpperCase()) {
    case 'HIGH':
      return 3;
    case 'MEDIUM':
      return 2;
    case 'LOW':
      return 1;
    default:
      return 0;
  }
}
