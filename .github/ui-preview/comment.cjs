// Invoked in a separate job from the read-only PR build.
module.exports = async (
  { github, context },
  state,
  pr = context.payload.pull_request,
) => {
  const { owner, repo } = context.repo;
  const fresh = (
    await github.rest.pulls.get({ owner, repo, pull_number: pr.number })
  ).data;
  if (fresh.state !== 'open' || fresh.head.sha !== pr.head.sha) return;
  const marker = '<!-- nyx-ui-preview -->';
  const comments = await github.paginate(github.rest.issues.listComments, {
    owner,
    repo,
    issue_number: pr.number,
    per_page: 100,
  });
  const old = comments.find(
    (c) => c.user?.login === 'github-actions[bot]' && c.body.startsWith(marker),
  );
  const sha = pr.head.sha.slice(0, 7);
  const url = new URL(process.env.PREVIEW_VIEWER);
  url.searchParams.set('pr', String(pr.number));
  const logs = `${context.serverUrl}/${owner}/${repo}/actions/runs/${context.payload.workflow_run?.id ?? context.runId}`;
  const link = `**[Preview UI](${url})**`;
  const label = old?.body.includes(link) ? link : 'Preview UI';
  const id = process.env.OFFLINE_ARTIFACT_ID;
  const download = /^[0-9]+$/.test(id ?? '') ? `${logs}/artifacts/${id}` : logs;
  const text = {
    building: `🟡 ${label} · Building \`${sha}\``,
    ready: `🟢 ${link} · Ready · \`${sha}\``,
    offline: `🟢 **[Download preview](${download})** · Unzip and open \`index.html\` · \`${sha}\``,
    failed: `🔴 ${label} · [Build failed](${logs}) · \`${sha}\``,
  }[state];
  const body = marker + '\n' + text;
  if (old)
    await github.rest.issues.updateComment({
      owner,
      repo,
      comment_id: old.id,
      body,
    });
  else
    await github.rest.issues.createComment({
      owner,
      repo,
      issue_number: pr.number,
      body,
    });
};
