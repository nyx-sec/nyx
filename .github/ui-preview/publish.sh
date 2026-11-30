#!/usr/bin/env bash
set -euo pipefail
payload="$RUNNER_TEMP/nyx-site/site.json"
[[ -f "$payload" && ! -L "$payload" ]]
[[ $(wc -c < "$payload") -le 20000000 ]]
current=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR" --jq '.head.sha + " " + .state')
if [[ "$current" != "$HEAD_SHA open" ]]; then exit 0; fi

# Keep only a single inert JSON payload on the dedicated, replaceable ref.
publish_dir=$(mktemp -d "$RUNNER_TEMP/nyx-publish.XXXXXXXX")
cd "$publish_dir"
cp -- "$payload" site.json
git init -q
git add -- site.json
git -c user.name=github-actions -c user.email=github-actions@users.noreply.github.com commit -qm "Preview #$PR at $HEAD_SHA"
gh auth setup-git
remote="https://github.com/$GITHUB_REPOSITORY.git"
ref="refs/heads/ui-preview/pr-$PR"
previous=$(git ls-remote "$remote" "$ref" | cut -f1)
git push --force-with-lease="$ref:$previous" "$remote" "HEAD:$ref"
# A published payload alone is not yet a clickable preview.
if curl --fail --silent --show-error --location --retry 3 --max-time 20 \
  "${PREVIEW_VIEWER}?pr=${PR}" --output "$publish_dir/viewer-response.html" &&
  grep -Fq 'Nyx · Preview UI' "$publish_dir/viewer-response.html"; then
  echo 'viewer_ready=true' >> "$GITHUB_OUTPUT"
elif [[ ${OFFLINE_ARTIFACT_ID:-} =~ ^[0-9]+$ ]]; then
  echo 'viewer_ready=false' >> "$GITHUB_OUTPUT"
else
  exit 1
fi
