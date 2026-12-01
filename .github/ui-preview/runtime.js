// This adapter is bundled only with the hosted, disposable sample.
(() => {
  const routes = window.nyxSample;
  const edits = new Map();
  const audit = [];
  const target = routes['/targets'].find((target) => target.active);
  const root = target.path;
  const offline = (message, status) =>
    Response.json({ error: message }, { status });
  function reviewed(finding) {
    return finding && edits.has(finding.fingerprint)
      ? { ...finding, ...edits.get(finding.fingerprint) }
      : finding;
  }
  function list(result, params) {
    const fields = {
      verification: 'dynamic_verdict',
      file: 'path',
    };
    let findings = result.findings.map(reviewed);
    for (const key of [
      'severity',
      'status',
      'category',
      'rule_id',
      'language',
      'confidence',
      'verification',
    ]) {
      const value = params.get(key);
      if (!value) continue;
      findings = findings.filter(
        (f) =>
          String(
            key === 'verification'
              ? (f.dynamic_verdict?.status ?? 'unverified')
              : f[fields[key] || key],
          ).toLowerCase() === value.toLowerCase(),
      );
    }
    const needle = params.get('search')?.toLowerCase();
    if (needle)
      findings = findings.filter((f) =>
        [f.path, f.rule_id, f.message].some((t) =>
          t?.toLowerCase().includes(needle),
        ),
      );
    const sort = params.get('sort_by');
    if (sort) {
      const levels =
        sort === 'severity'
          ? { high: 0, medium: 1, low: 2 }
          : { low: 1, medium: 2, high: 3 };
      const key = (f) => {
        if (sort === 'severity' || sort === 'confidence')
          return levels[f[sort]?.toLowerCase()] ?? 0;
        return (
          f[fields[sort] || (sort === 'score' ? 'rank_score' : sort)] ?? ''
        );
      };
      findings.sort((a, b) =>
        String(key(a)).localeCompare(String(key(b)), undefined, {
          numeric: true,
        }),
      );
      if (params.get('sort_dir') === 'desc') findings.reverse();
    }
    const page = Math.max(1, Number(params.get('page') || 1));
    const perPage = Math.max(1, Number(params.get('per_page') || 50));
    return {
      scan_root: result.scan_root,
      page,
      per_page: perPage,
      total: findings.length,
      findings: findings.slice((page - 1) * perPage, page * perPage),
    };
  }

  const nativeFetch = window.fetch.bind(window);
  window.fetch = async (input, init = {}) => {
    const url = new URL(input?.url ?? input, 'https://nyx.invalid');
    if (!url.pathname.startsWith('/api/')) return nativeFetch(input, init);
    const path = url.pathname.slice(4),
      q = url.searchParams;
    const method = (init.method || input?.method || 'GET').toUpperCase();
    if (method === 'POST' && path === '/triage') {
      const body = JSON.parse(init.body);
      if (body.target_id != null && body.target_id !== target.id)
        return offline('Target not found.', 404);
      const noteOnly = body.state == null;
      if (
        noteOnly &&
        (body.fingerprints?.length !== 1 || typeof body.note !== 'string')
      )
        return offline(
          'A note-only edit requires one fingerprint and a note.',
          400,
        );
      const scoped = body.scan_id != null;
      const scanPath = scoped ? `/scans/${body.scan_id}/findings` : '/findings';
      const rows = routes[scanPath]?.findings;
      if (!rows) return offline('Scan not found.', 404);
      if (!body.fingerprints?.length)
        return offline('Fingerprints must not be empty.', 400);
      const selected = body.fingerprints.map((fp) =>
        rows.find((row) => row.fingerprint === fp),
      );
      if (selected.some((row) => !row))
        return offline('A selected finding is absent from this scan.', 404);

      for (const row of selected) {
        const fp = row.fingerprint;
        const detail = scoped
          ? `/targets/${target.id}/scans/${body.scan_id}/findings/${row.index}`
          : `/findings/${row.index}`;
        const previous = reviewed(routes[detail] ?? row);
        const note = body.note ?? previous.triage_note ?? '';
        edits.set(fp, {
          ...edits.get(fp),
          ...(noteOnly ? {} : { status: body.state, triage_state: body.state }),
          triage_note: note,
        });
        audit.unshift({
          id: -audit.length - 1,
          fingerprint: fp,
          action: noteOnly
            ? 'edit_note'
            : selected.length > 1
              ? 'bulk_set_state'
              : 'set_state',
          previous_state: previous.triage_state,
          new_state: body.state ?? previous.triage_state,
          note,
          timestamp: new Date().toISOString(),
        });
      }
      return Response.json({ updated: selected.length, state: body.state });
    }
    if (method !== 'GET')
      return offline('This action requires a local Nyx server.', 405);
    if (q.has('target_id') && q.get('target_id') !== target.id)
      return offline('Target not found.', 404);
    if (path === '/findings' || /^\/scans\/[^/]+\/findings$/.test(path)) {
      const result = routes[path];
      return result
        ? Response.json(list(result, q))
        : offline('Scan not found.', 404);
    }
    if (path === '/overview' && edits.size) {
      const findings = routes['/findings'].findings.map(reviewed);
      const open = {};
      for (const f of findings) {
        if (f.status === 'open') open[f.severity] = (open[f.severity] ?? 0) + 1;
      }
      return Response.json({
        ...routes[path],
        open_by_severity: open,
        triage_coverage:
          findings.filter((f) => f.triage_state !== 'open').length /
          findings.length,
      });
    }
    if (path === '/triage/audit') {
      const fingerprint = q.get('fingerprint');
      const entries = [...audit, ...routes[path].entries].filter(
        (entry) => !fingerprint || entry.fingerprint === fingerprint,
      );
      const page = Math.max(1, Number(q.get('page') || 1));
      const perPage = Math.min(
        500,
        Math.max(1, Number(q.get('per_page') || 50)),
      );
      return Response.json({
        entries: entries.slice((page - 1) * perPage, page * perPage),
        total: entries.length,
        page,
        per_page: perPage,
      });
    }
    for (const name of ['path', 'file']) {
      const value = q.get(name);
      if (value?.startsWith(root + '/'))
        q.set(name, value.slice(root.length + 1));
    }
    // Scope is implicit in this single-project fixture.
    q.delete('target_id');
    q.sort();
    if (path === '/files') {
      for (const key of [...q.keys()]) if (key !== 'path') q.delete(key);
    }
    const exact = path + (q.size ? '?' + q : '');
    let result = Object.hasOwn(routes, exact) ? routes[exact] : routes[path];
    if (result === undefined)
      return offline('This selection is outside the sample scan.', 404);
    if (result?.fingerprint) result = reviewed(result);
    return Response.json(result);
  };
  window.EventSource = class extends EventTarget {
    close() {}
  };
})();
