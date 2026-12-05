const workflow = 'performance.yml';

function matchesRunSource(pr, run) {
  // A branch and SHA can be reused by a later PR. Match the original run's
  // creation time, including for reruns started after the PR merged.
  const created = Date.parse(run.created_at);
  return run.event === 'pull_request' && pr.base.repo.id === run.repository.id &&
    pr.head.repo && pr.head.repo.id === run.head_repository?.id && pr.head.ref === run.head_branch &&
    Date.parse(pr.created_at) <= created && (!pr.closed_at || created <= Date.parse(pr.closed_at)) &&
    (!run.pull_requests.length || run.pull_requests.some(link => link.number === pr.number));
}

function branchPulls(github, repo, source, branch) {
  return github.paginate(github.rest.pulls.list, {
    ...repo, state: 'all', head: `${source.owner.login}:${branch}`, per_page: 100,
  });
}

// Fork runs can omit pull_requests. Check for ambiguous branch reuse before
// filtering on the PR's current target, head, or state, which may have changed.
function pullForRun(candidates, run) {
  const matches = candidates.filter(pr => matchesRunSource(pr, run));
  if (matches.length === 1) return matches[0];
}

// Keep builds in pull_request context. This dispatch job handles GitHub API
// metadata only and exits as soon as the reviewed head has a benchmark attempt.
async function request({github, context, core, prNumber, reviewedHead, pause}) {
  const repo = context.repo;
  const {actions, pulls} = github.rest;
  const sleep = pause || (() => new Promise(resolve => setTimeout(resolve, 15000)));
  const pull = async () => (await pulls.get({...repo, pull_number: prNumber})).data;
  const pr = await pull();
  if (pr.state !== 'open' || pr.base.ref !== 'master' || !pr.head.repo) {
    throw new Error('Select an open pull request targeting master.');
  }

  const reviewed = (reviewedHead || '').trim().toLowerCase();
  if ((pr.head.repo.id !== pr.base.repo.id || reviewed) &&
      (!/^[0-9a-f]{40}$/.test(reviewed) || reviewed !== pr.head.sha)) {
    throw new Error('Enter the full reviewed commit SHA matching the current PR head.');
  }

  const {data} = await actions.listWorkflowRuns({
    ...repo, workflow_id: workflow, event: 'pull_request', head_sha: pr.head.sha, per_page: 100,
  });
  const matchingRuns = data.workflow_runs.filter(r => matchesRunSource(pr, r) && r.head_sha === pr.head.sha);
  const candidates = matchingRuns.some(r => !r.pull_requests.length)
    ? await branchPulls(github, repo, pr.head.repo, pr.head.ref) : [pr];
  let run = matchingRuns.find(r => pullForRun(candidates, r)?.number === prNumber);
  if (!run) throw new Error('No pull_request Performance run exists for this head. Reopen or update the PR to create one.');
  const target = {...repo, run_id: run.id};
  const accepted = async attempt => {
    const url = `${run.html_url}/attempts/${attempt}`;
    await core.summary.addRaw(`[Benchmark attempt ${attempt} for PR #${prNumber} at ${pr.head.sha}](${url})`).write();
  };

  let approved = false;
  // The API only accepts a rerun after the previous attempt completes. Wait for
  // the short initial eligibility check, or attach as soon as a build is queued.
  while (run.status !== 'completed' || run.conclusion === 'action_required') {
    if (run.conclusion === 'action_required' && !approved) {
      await actions.approveWorkflowRun(target);
      approved = true;
    }
    if (run.run_attempt > 1 && run.conclusion !== 'action_required') return accepted(run.run_attempt);
    if (pr.head.repo.id === pr.base.repo.id) {
      const {data: {jobs}} = await actions.listJobsForWorkflowRunAttempt({
        ...target, attempt_number: run.run_attempt, per_page: 100,
      });
      if (jobs.some(j => j.name.startsWith('Build benchmark (') && j.conclusion !== 'skipped')) {
        return accepted(run.run_attempt);
      }
    }
    await sleep();
    run = (await actions.getWorkflowRun(target)).data;
  }

  const current = await pull();
  if (current.state !== 'open' || current.base.ref !== 'master' || current.head.sha !== run.head_sha ||
      !matchesRunSource(current, run)) throw new Error('PR changed after review.');
  await actions.reRunWorkflow(target);
  await accepted(run.run_attempt + 1);
}

async function forkReport({github, context, core}) {
  const repo = context.repo;
  const {actions, repos} = github.rest;
  const {workflow_run: run, repository} = context.payload;
  const {data: expected} = await actions.getWorkflow({...repo, workflow_id: workflow});
  if (run.workflow_id !== expected.id || run.event !== 'pull_request' || run.repository.id !== repository.id ||
      run.status !== 'completed' || run.run_attempt < 2 || !run.head_repository ||
      run.head_repository.id === repository.id || run.conclusion === 'cancelled') return;

  const candidates = await branchPulls(github, repo, run.head_repository, run.head_branch);
  const pr = pullForRun(candidates, run);
  if (!pr || pr.base.ref !== 'master' || pr.head.sha !== run.head_sha || (pr.state !== 'open' && !pr.merged_at)) return;

  // Select the immutable artifact ID inside this run and attempt. Only the
  // trusted renderer consumes report.json. The binaries never reach this job.
  const name = `performance-${run.run_attempt}`;
  const {data: {artifacts}} = await actions.listWorkflowRunArtifacts({...repo, run_id: run.id, name, per_page: 100});
  const report = artifacts.find(a => a.name === name && !a.expired && a.workflow_run?.id === run.id &&
    a.workflow_run.repository_id === repository.id && a.workflow_run.head_repository_id === pr.head.repo.id &&
    a.workflow_run.head_sha === pr.head.sha);
  if (!report && run.conclusion === 'success') {
    core.notice('This attempt produced no benchmark report. If the original run predates reviewed fork runs, reopen or update the PR, then dispatch again for the reviewed head.');
  }
  const linked = run.pull_requests.find(p => p.number === pr.number);
  const baseTip = linked?.base.sha || pr.base.sha;
  const comparison = await repos.compareCommitsWithBasehead({...repo, basehead: `${baseTip}...${pr.head.sha}`, per_page: 1});
  core.setOutput('pr', String(pr.number));
  core.setOutput('base', comparison.data.merge_base_commit.sha);
  core.setOutput('head', pr.head.sha);
  core.setOutput('report-id', report ? String(report.id) : '');
}

module.exports = {request, forkReport};
