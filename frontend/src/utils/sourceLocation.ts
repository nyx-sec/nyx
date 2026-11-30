import type { FindingView } from '../api/types';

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

  return {
    sourceLine: lineInFile(evidence?.source),
    sinkLine: lineInFile(evidence?.sink),
    findingLine: lineInFile(finding),
    flowLines: new Set(
      evidence?.flow_steps
        ?.filter((step) => isSameFile(step.file))
        .map((step) => step.line),
    ),
  };
}
