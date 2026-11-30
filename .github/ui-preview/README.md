# UI pull request previews

The UI preview workflow scans public fixtures twice with the PR's local API.
Chromium checks the current and historical findings, a cross-file trace, and a
triage edit against the loopback server and again against the hosted sample.
Reviewers' sample edits last for the current page session. Same-repository
builds also attach a 30-day `ui-preview-offline` artifact. If the Pages viewer
is unavailable, the PR comment links to this download. Unzip it and open
`index.html` to use the sample offline.

Each open PR has one bot comment and one reusable preview branch,
`ui-preview/pr-N`. The branch contains only a JSON payload. The Pages viewer
loads it into a sandboxed iframe. Closing the PR removes the branch. Fork
artifacts are published by a separate workflow from the default branch.

The static viewer at `nyx-sec/nyx-ui-previews` is the copy of `viewer.html`
served as `index.html`. Update that file when changing the payload format.
