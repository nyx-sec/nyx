import type { FileVersion, FindingView } from '../api/types';

export interface SourceLocation {
  path: string;
  line: number;
  col: number;
}

// Evidence can contain an absolute path while the Explorer tree uses paths
// relative to the target. Only strip a complete directory prefix.
export function sourcePath(path: string, scanRoot?: string): string {
  const windows = /^[a-z]:[\\/]|^\\\\/i.test(scanRoot || path);
  const normalize = (value: string) =>
    (windows ? value.replace(/\\/g, '/') : value).replace(/^(?:\.\/)+/, '');
  const file = normalize(path);
  if (!scanRoot) return file;
  const prefix = normalize(scanRoot).replace(/\/+$/, '') + '/';
  return file.startsWith(prefix) ? file.slice(prefix.length) : file;
}

export function highlightsForFile(finding: FindingView, path: string) {
  const file = sourcePath(path, finding.scan_root);
  const isSameFile = (other: string) =>
    sourcePath(other, finding.scan_root) === file;
  const evidence = finding.evidence;
  const lineInFile = (location?: SourceLocation) =>
    location && isSameFile(location.path) ? location.line : undefined;

  const steps =
    evidence?.flow_steps?.filter((step) => isSameFile(step.file)) ?? [];
  const snippets = steps.flatMap((step) =>
    step.snippet?.trim()
      ? [{ line: step.line, text: step.snippet.trim() }]
      : [],
  );
  const expectedHash = Object.entries(evidence?.trace_file_hashes ?? {}).find(
    ([path]) => isSameFile(path),
  )?.[1];

  return {
    trace: steps.length
      ? { snippets, expectedHash, startedAt: finding.scan_started_at }
      : undefined,
    sourceLine: lineInFile(evidence?.source),
    sinkLine: lineInFile(evidence?.sink),
    findingLine: lineInFile(finding),
    flowLines: new Set(steps.map((step) => step.line)),
  };
}

export type FileHighlights = ReturnType<typeof highlightsForFile>;
type RecordedTrace = NonNullable<FileHighlights['trace']>;

// Old scans have line snippets but no file digest. A file written since the
// scan cannot be identified from snippets alone (two lines may be identical).
export function matchesRecordedTrace(
  trace: RecordedTrace,
  file: FileVersion,
  lineAt: (line: number) => string | undefined,
  visible?: { first: number; last: number },
): boolean {
  if (trace.expectedHash && file.content_hash) {
    if (trace.expectedHash !== file.content_hash) return false;
  } else if (
    trace.startedAt &&
    file.modified_at &&
    Date.parse(file.modified_at) > Date.parse(trace.startedAt)
  ) {
    return false;
  }

  return trace.snippets.every(({ line, text }) => {
    if (visible && (line < visible.first || line > visible.last)) return true;
    const current = lineAt(line)?.trim();
    if (current === text) return true;
    // Rust trims a 120-byte prefix at a UTF-8 boundary, then appends '...'.
    if (!current || !text.endsWith('...')) return false;
    const prefix = text.slice(0, -3);
    const bytes = new TextEncoder().encode(prefix).length;
    return bytes >= 117 && bytes <= 120 && current.startsWith(prefix);
  });
}

export function previewForFinding(finding: FindingView) {
  const context = finding.code_context;
  const { trace } = highlightsForFile(finding, finding.path);
  if (
    context &&
    (!trace ||
      matchesRecordedTrace(
        trace,
        context,
        (line) => context.lines[line - context.start_line],
        {
          first: context.start_line,
          last: context.start_line + context.lines.length - 1,
        },
      ))
  )
    return { context, saved: false };

  const snippet = trace?.snippets.find((step) => step.line === finding.line);
  if (snippet)
    return {
      context: {
        lines: [snippet.text],
        start_line: snippet.line,
        highlight_line: snippet.line,
      },
      saved: true,
    };
}
