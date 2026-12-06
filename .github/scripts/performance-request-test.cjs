const {test} = require('node:test');
const assert = require('node:assert/strict');
const {request, forkReport} = require('./performance-request.cjs');

function fixture() {
  const repository = {id: 1, owner: {login: 'owner'}};
  const source = {id: 2, owner: {login: 'contributor'}};
  const pr = {number: 10, state: 'open', created_at: '2026-01-05T00:00:00Z',
    head: {sha: 'b'.repeat(40), ref: 'change', repo: source},
    base: {sha: 'a'.repeat(40), ref: 'master', repo: repository}};
  const run = {id: 20, workflow_id: 30, repository, event: 'pull_request', status: 'completed',
    conclusion: 'success', run_attempt: 2, head_repository: source, head_sha: pr.head.sha,
    head_branch: pr.head.ref, pull_requests: [], created_at: '2026-01-06T00:00:00Z', html_url: 'https://example.org/runs/20'};
  const artifact = {id: 40, name: 'performance-2', expired: false,
    workflow_run: {id: run.id, repository_id: repository.id, head_repository_id: source.id, head_sha: pr.head.sha}};
  const outputs = {};
  const core = {notice: () => {}, setOutput: (key, value) => { outputs[key] = value; },
    summary: {addRaw: message => ({write: () => { outputs.summary = message; }})}};
  const actions = {
    getWorkflow: async args => {
      assert.equal(args.workflow_id, 'performance.yml');
      return {data: {id: 30}};
    },
    listWorkflowRuns: async args => {
      assert.equal(args.workflow_id, 'performance.yml');
      assert.equal(args.event, 'pull_request');
      return {data: {workflow_runs: [run]}};
    },
    listWorkflowRunArtifacts: async () => ({data: {artifacts: [artifact]}}),
  };
  const pulls = {get: async () => ({data: pr}), list: async args => {
    assert.equal(args.state, 'all');
    assert.equal(args.head, `${pr.head.repo.owner.login}:${pr.head.ref}`);
    return {data: [pr]};
  }};
  const repos = {compareCommitsWithBasehead: async () => ({data: {merge_base_commit: {sha: pr.base.sha}}})};
  const context = {repo: {owner: 'owner', repo: 'project'}, payload: {workflow_run: run, repository}};
  const github = {rest: {actions, pulls, repos}, paginate: async (method, args) => (await method(args)).data};
  return {pr, run, artifact, actions, outputs, context, github, core, prNumber: 10, reviewedHead: pr.head.sha};
}

test('a reviewed skipped fork attempt is approved and rerun under the same PR ref', async () => {
  const f = fixture();
  Object.assign(f.run, {run_attempt: 1, conclusion: 'action_required'});
  const calls = [];
  f.actions.approveWorkflowRun = async args => calls.push(['approve', args.run_id]);
  f.actions.getWorkflowRun = async () => ({data: {...f.run, conclusion: 'success'}});
  f.actions.reRunWorkflow = async args => calls.push(['rerun', args.run_id]);
  await request({...f, pause: async () => {}});
  assert.deepEqual(calls, [['approve', 20], ['rerun', 20]]);
  assert.match(f.outputs.summary, /attempts\/2/);
});

test('a reviewed run in progress links immediately', async () => {
  const f = fixture();
  f.run.status = 'in_progress';
  await request(f);
  assert.match(f.outputs.summary, /attempts\/2/);
});

test('an active same-repository build uses its current attempt', async () => {
  const f = fixture();
  f.pr.head.repo = f.run.head_repository = f.pr.base.repo;
  Object.assign(f.run, {run_attempt: 1, status: 'in_progress', conclusion: null});
  f.actions.listJobsForWorkflowRunAttempt = async () => ({data: {jobs: [{name: 'Build benchmark (base)', conclusion: null}]}});
  await request(f);
  assert.match(f.outputs.summary, /attempts\/1/);
});

test('a skipped path-unmatched run can be measured manually', async () => {
  const f = fixture();
  f.pr.head.repo = f.run.head_repository = f.pr.base.repo;
  f.run.run_attempt = 1;
  let requested;
  f.actions.reRunWorkflow = async args => { requested = args.run_id; };
  await request({...f, reviewedHead: undefined});
  assert.equal(requested, f.run.id);
  assert.match(f.outputs.summary, /attempts\/2/);
});

test('a fork requires the matching full reviewed SHA before any action', async () => {
  for (const reviewedHead of [undefined, '', 'b'.repeat(7), 'c'.repeat(40)]) {
    const f = fixture();
    f.actions.listWorkflowRuns = () => assert.fail('must validate review before selecting a run');
    await assert.rejects(request({...f, reviewedHead}), /full reviewed commit SHA/);
  }
});

test('a matching commit from another source repository cannot be queued', async () => {
  const f = fixture();
  f.run.head_repository = {id: 3};
  await assert.rejects(request(f), /No pull_request Performance run/);
});

test('a reviewed fork report is resolved using the immutable artifact from its attempt', async () => {
  const f = fixture();
  await forkReport(f);
  assert.deepEqual(f.outputs, {pr: '10', base: f.pr.base.sha, head: f.pr.head.sha, 'report-id': '40'});
});

test('a PR merged during a fork run can receive the original report', async () => {
  for (const linked of [true, false]) {
    const f = fixture();
    f.pr.state = 'closed';
    f.pr.closed_at = f.pr.merged_at = '2026-01-07T00:00:00Z';
    const base = linked ? 'c'.repeat(40) : f.pr.base.sha;
    if (linked) f.run.pull_requests = [{number: f.pr.number, base: {sha: base}}];
    f.github.rest.repos.compareCommitsWithBasehead = async args => {
      assert.equal(args.basehead, `${base}...${f.pr.head.sha}`);
      return {data: {merge_base_commit: {sha: 'd'.repeat(40)}}};
    };
    await forkReport(f);
    assert.deepEqual(f.outputs, {pr: '10', base: 'd'.repeat(40), head: f.pr.head.sha, 'report-id': '40'});
  }
});

test('reused branches, unrelated links, retargets and unmerged closures cannot redirect reports', async () => {
  for (const mutate of [
    f => { f.pr.created_at = '2026-01-07T00:00:00Z'; },
    f => { f.pr.state = 'closed'; f.pr.closed_at = f.pr.merged_at = '2026-01-05T12:00:00Z'; },
    f => { f.run.pull_requests = [{number: 11}]; },
    f => { f.pr.base.ref = 'release'; },
    f => { f.pr.state = 'closed'; f.pr.closed_at = '2026-01-07T00:00:00Z'; },
    f => { f.github.rest.pulls.list = async () => ({data: [f.pr, {...f.pr, number: 11}]}); },
    f => { f.github.rest.pulls.list = async () => ({data: [f.pr, {...f.pr, number: 11,
      head: {...f.pr.head, sha: 'c'.repeat(40)}, base: {...f.pr.base, ref: 'release'}}]}); },
  ]) {
    const f = fixture();
    mutate(f);
    await forkReport(f);
    assert.deepEqual(f.outputs, {});
  }
});

test('dispatch skips a run created for an earlier PR on the same branch and SHA', async () => {
  const f = fixture();
  f.run.created_at = '2026-01-04T00:00:00Z';
  await assert.rejects(request(f), /No pull_request Performance run/);
});

test('dispatch requires a unique PR when GitHub omits the run association', async () => {
  const f = fixture();
  f.github.rest.pulls.list = async () => ({data: [f.pr, {...f.pr, number: 11}]});
  await assert.rejects(request(f), /No pull_request Performance run/);
});

test('other workflows and stale PR heads cannot publish', async () => {
  for (const mutate of [f => { f.run.workflow_id++; }, f => { f.pr.head.sha = 'c'.repeat(40); }]) {
    const f = fixture();
    mutate(f);
    await forkReport(f);
    assert.deepEqual(f.outputs, {});
  }
});

test('a previous attempt or unrelated artifact cannot supply the report', async () => {
  for (const mutate of [a => { a.name = 'performance-1'; }, a => { a.workflow_run.id++; }]) {
    const f = fixture();
    mutate(f.artifact);
    await forkReport(f);
    assert.equal(f.outputs['report-id'], '');
  }
});
