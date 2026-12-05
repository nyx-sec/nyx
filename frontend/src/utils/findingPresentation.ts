import type { FindingView } from '../api/types';

// Use just the operation for short, unambiguous expressions. Arbitrary code
// stays in the recorded trace rather than being reinterpreted as a title.
function operation(snippet?: string) {
  const text = snippet?.trim() ?? '';
  if (/^[\w$.]+$/.test(text)) return text;
  return text.match(
    /^(?:(?:const|let|var)\s+[\w$]+\s*=\s*)?(?:await\s+)?([\w$.]+)\s*\(/,
  )?.[1];
}

export function findingTitle(
  finding: Pick<FindingView, 'rule_id' | 'message' | 'evidence'>,
): string {
  const evidence = finding.evidence;
  const message = finding.message?.trim();
  // List responses carry the scanner's short flow diagnostic without the full evidence.
  const flow = message?.match(/^unsanitised [^\n]+? flows from (.+?) → (.+)$/i);
  const source = operation(evidence?.source?.snippet) ?? operation(flow?.[1]);
  const sink = operation(evidence?.sink?.snippet) ?? operation(flow?.[2]);
  if (!evidence?.state && source && sink) {
    const request = source.match(/^req\.(body|query)\.([\w$]+)$/);
    const origin = request ? `Request ${request[1]} ${request[2]}` : source;
    return `${origin} reaches ${sink}`;
  }
  const auth =
    finding.rule_id === 'state-unauthed-access' &&
    message?.match(
      /^sensitive operation `([^`]+)` reached without authentication$/i,
    );
  if (auth) return `No authentication check recorded before ${auth[1]}`;
  return (
    message?.split('\n')[0] ||
    evidence?.explanation?.trim().split('\n')[0] ||
    finding.rule_id
  );
}

const STATE_FIX: Record<string, string> = {
  'state-unauthed-access':
    'Check authentication before this operation, or require it in the handler’s middleware.',
  'state-use-after-close':
    'Move the last use of the resource before the call that releases it.',
  'state-double-close':
    'Give one code path responsibility for releasing the resource.',
  'state-resource-leak':
    'Release the resource on every exit, including error paths.',
  'state-resource-leak-possible':
    'Check that the resource is released on each possible exit.',
};

export function findingRemediation(finding: FindingView): string | undefined {
  if (STATE_FIX[finding.rule_id]) return STATE_FIX[finding.rule_id];
  const sink = operation(finding.evidence?.sink?.snippet);
  if (sink && /^(?:fs\.(?:promises\.)?)?readFile(?:Sync)?$/.test(sink)) {
    return 'If reads belong in one directory, check that the resolved file is inside it before opening it.';
  }
  if (sink === 'fetch' || sink === 'requests.get' || sink === 'axios.get') {
    return 'Restrict the request and any redirects to destinations this handler is allowed to contact.';
  }
  if (
    sink &&
    /^(?:document\.write|[\w$.]+\.(?:innerHTML|outerHTML))$/.test(sink)
  ) {
    return 'Use a text-only DOM API for values that should be displayed as text.';
  }
  if (/(?:^|[._-])(?:sqli|sql-injection)(?:$|[._-])/i.test(finding.rule_id)) {
    return 'Bind input as a query parameter in the database call.';
  }
  return undefined;
}
