import { describe, expect, it } from 'vitest';
import type { FindingView } from '@/api/types';
import {
  highlightsForFile,
  matchesRecordedTrace,
  previewForFinding,
} from '@/utils/sourceLocation';

const root = '/repo';
const path = 'src/Peer.java';
const before = '2026-11-29T12:00:00Z';
const scanned = '2026-11-30T12:00:00Z';
const edited = '2026-12-01T12:00:00Z';
const snippets = [
  'context()',
  'listen()',
  'accept()',
  'input()',
  'read()',
  'write()',
];
const steps = snippets.map((snippet, i) => ({
  kind: 'call' as const,
  file: path,
  step: i + 1,
  line: 2 * i + 2,
  col: 5,
  snippet,
}));
const finding = {
  path,
  line: 12,
  col: 5,
  scan_root: root,
  scan_started_at: scanned,
  evidence: { flow_steps: steps },
} as FindingView;
const trace = highlightsForFile(finding, root + '/' + path).trace!;
const current = snippets.flatMap((snippet) => ['other()', '  ' + snippet]);
const lineAt = (line: number) => current[line - 1];

describe('source for a recorded trace', () => {
  it('uses one-based coordinates on the original file and catches an inserted line on older scans', () => {
    expect(matchesRecordedTrace(trace, { modified_at: before }, lineAt)).toBe(
      true,
    );
    expect(matchesRecordedTrace(trace, {}, (line) => current[line - 2])).toBe(
      false,
    );
    expect(matchesRecordedTrace(trace, { modified_at: edited }, lineAt)).toBe(
      false,
    );
    expect(matchesRecordedTrace(trace, {}, () => undefined)).toBe(false);
  });

  it('detects edits outside the trace and accepts identical bytes after a checkout', () => {
    const hashed = { ...trace, expectedHash: 'original' };
    expect(
      matchesRecordedTrace(hashed, { content_hash: 'edited' }, lineAt),
    ).toBe(false);
    expect(
      matchesRecordedTrace(
        hashed,
        { content_hash: 'original', modified_at: edited },
        lineAt,
      ),
    ).toBe(true);
  });

  it('checks truncated scan snippets and keeps evidence scoped to its file', () => {
    const long = {
      ...trace,
      snippets: [{ line: 1, text: 'x'.repeat(120) + '...' }],
    };
    expect(matchesRecordedTrace(long, {}, () => 'x'.repeat(121))).toBe(true);
    expect(matchesRecordedTrace(long, {}, () => 'y'.repeat(121))).toBe(false);
    expect(highlightsForFile(finding, 'other/Peer.java').trace).toBeUndefined();
  });

  it('replaces edited or missing inline context with the recorded sink', () => {
    const changed = {
      ...finding,
      code_context: {
        start_line: 11,
        highlight_line: 12,
        lines: ['for (...)', 'assert(...)'],
      },
    };
    for (const f of [finding, changed]) {
      expect(previewForFinding(f)).toEqual({
        saved: true,
        context: { start_line: 12, highlight_line: 12, lines: ['write()'] },
      });
    }
    const context = {
      start_line: 11,
      highlight_line: 12,
      lines: current.slice(10),
    };
    expect(previewForFinding({ ...finding, code_context: context })).toEqual({
      context,
      saved: false,
    });
  });
});
