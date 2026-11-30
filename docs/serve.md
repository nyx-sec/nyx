# `nyx serve`: the browser UI

The CLI is fine for CI. For triage, you want context: the source snippet, the dataflow path, the history of how a finding has moved across scans, and a place to record decisions that survive the next run. `nyx serve` boots a local React UI bound to loopback.

```bash
nyx serve                         # opens http://localhost:9700 in your default browser
nyx serve ./my-project            # serve a specific project root
nyx serve --port 9750             # override port
nyx serve --no-browser            # don't auto-open
```

Persistent settings live under `[server]` in `nyx.conf` / `nyx.local`.

```mermaid
flowchart LR
    Scan["nyx scan<br/>or UI-started scan"] --> Cache[".nyx findings<br/>plus SQLite project index"]
    Cache --> Serve["nyx serve<br/>loopback API and embedded React UI"]
    Serve --> Review["Review findings<br/>flow, evidence, history"]
    Review --> Triage["Update triage state<br/>investigate, suppress, accept, fix"]
    Triage --> Sync[".nyx/triage.json<br/>optional repo-synced state"]
    Sync --> Cache
```

Starting a scan from the UI runs dynamic verification on `Confidence >= Medium`
findings by default. Check "Skip dynamic verification" in the scan modal to get
a fast static-only result. See [Dynamic verification](dynamic.md) for details.

<p align="center"><img src="assets/screenshots/docs/serve-overview.png" alt="Nyx UI overview: total findings, severity breakdown, language and category distribution, top affected files" width="900"/></p>

## What it serves, and what it doesn't

The frontend is built and embedded into the `nyx` binary at compile time. There's no separate install step, and the binary serves the entire UI from memory; nothing is fetched from a CDN. The UI talks to the local Nyx process over a small JSON API.

There is **no** account, no telemetry, no remote logging, no auto-update ping. The data the UI shows is the data on your disk: the SQLite project index plus `.nyx/triage.json`.

## Security model

`nyx serve` enforces three things:

1. **Loopback bind only.** `--host` and `[server].host` are clamped to `127.0.0.1`, `localhost`, or `::1`. Any other value is refused at startup with `Nyx serve only binds to loopback addresses; refused host '<value>'` ([`src/commands/serve.rs`](https://github.com/nyx-sec/nyx/blob/master/src/commands/serve.rs)).
2. **Host-header check.** Every request must carry a `Host` header that matches the bound address and port. Missing or mismatched headers get a `400 invalid Host header`. Defends against DNS rebinding ([`src/server/security.rs`](https://github.com/nyx-sec/nyx/blob/master/src/server/security.rs)).
3. **CSRF on mutations.** `POST` / `PUT` / `PATCH` / `DELETE` requests must carry a per-process CSRF token in the `x-nyx-csrf` header. The token is generated once when the server starts and exposed at `GET /api/health` so the embedded SPA can read it. Cross-origin mutations are rejected before the CSRF check via the `Origin` header.

If you forward the port over SSH or expose it through a reverse proxy, the host-header check will reject the request because the `Host` won't match `localhost:9700`. That's the intended behaviour. Don't do this without a deliberate reason; the loopback bind is part of the security model.

## The pages

| Path | Page |
|---|---|
| `/` | Overview |
| `/findings` | Findings list |
| `/targets/:targetId/scans/:scanId/findings/:id` | Finding in a specific project and scan |
| `/triage` | Triage |
| `/explorer` | Explorer |
| `/scans` | Scans |
| `/scans/:id` | Scan detail and compare |
| `/rules` | Rules |
| `/rules/:id` | Rule detail |
| `/config` | Config |

Links from findings, scan history, and comparisons retain the project and scan. A bookmark opens the original evidence while that run is available. Older `/findings/:id` links resolve against the active project’s latest results. Selecting a source location opens the current working tree at the recorded file and line.

### Overview and Health Score

Overview opens with the latest scan’s grade. Each bar shows the score after one step in the calculation. Expand **Score details** for the arithmetic, or select the finding count to see every result. The charts show where findings cluster across files, languages, and categories. The short table links directly to the evidence for each open finding.

**Trace diff** beside **Compare scans** opens the saved traces for the latest pair. In **Analysis coverage**, **Browse functions** opens Explorer. Choose a file, then a function under **Function inputs** to see what reaches its return value.

#### How the Health Score is calculated

The grade uses the findings and file count from the latest completed scan. The score starts at 100. A scan that covered at least one file and reported no findings earns an A. A scan with no findings and a zero or unknown file count has no grade. Older scans with findings can still be graded when their file count is missing.

**Finding density** counts security and reliability findings. Each contributes its severity weight multiplied by its credibility. Credibility combines confidence, symbolic evidence and source context, capped at 1.2 per finding.

| Factor | Weights |
|---|---|
| Severity | High 10, medium 3, low 0.5 |
| Confidence | High 1, medium 0.6, low 0.3, unspecified 0.5 |
| Symbolic evidence | Confirmed 1.2, unattempted or absent 1, inconclusive 0.7, infeasible 0.1 |
| Source context | Cross-file flow 1.15, same-file flow 1, no recorded flow 0.75. A recognized test path uses 0.3. |

Divide the weighted sum by `sqrt(scanned files / 100)`, using a file count between 100 and 50,000. A missing file count uses a divisor of 1. Scanned files include files whose analysis was reused. The density score is `100 − 22 × log10(1 + density / 4)`, with a minimum of 0.

**Quality advisories** deduct 0.05 points each, up to 15 points. **High-severity limits** then apply to the sum of credibility across high-severity security and reliability findings, rounded to the nearest whole number.

| Weighted high-severity count | Score limit |
|---|---|
| 0 | Minimum 70 |
| 1 | Maximum 85 |
| 2 | Maximum 78 |
| 3–5 | Maximum 68 |
| 6–10 | Maximum 58 |
| 11 or more | Maximum 45 |

The final score is rounded to a whole number. A starts at 90, B at 80, C at 70 and D at 60. Scores below 60 earn F. The score breakdown reports the point change and running subtotal for each applicable step.

Review status, false-positive labels, suppression decisions, finding age and changes since previous scans are tracked separately. The grade stays tied to the evidence the scan recorded. An infeasible symbolic path carries less weight. A runtime verification attempt that fails to confirm a finding leaves its static evidence in place.

The grade reflects Nyx's coverage of the source files and rules in that scan. Runtime configuration, IAM policies, secret stores and dependency advisories fall outside its scope. Projects with limited language coverage may receive high grades with little code evaluated.

### Findings and Finding detail

The findings list is filterable by severity, confidence, category, language, rule ID, and triage state.

Finding detail shows the selected run and up to seven earlier runs for the same project. The history strip distinguishes a matching finding, a scan that did not report it, and unavailable evidence. A unique match opens the finding saved in that run.

<p align="center"><img src="assets/screenshots/docs/serve-findings-list.png" alt="Nyx findings list: 13 findings filtered by severity/confidence/rule, with status badges, file paths, and language tags" width="900"/></p>

Clicking through opens the **flow visualiser**: a numbered walk from source to sink with the snippet at each step, cross-file markers when the path leaves the current file, the rule's "How to fix" guidance, and the engine's evidence object inline.

<p align="center"><img src="assets/screenshots/docs/serve-finding-detail.png" alt="Nyx finding detail: HIGH taint-unsanitised-flow showing source → call → sink steps, How to fix guidance, and evidence panel" width="900"/></p>

Engine notes call out when precision was bounded for that finding (`OriginsTruncated`, `PointsToTruncated`, `WorklistCapped`, `PredicateStateWidened`, `SsaLoweringBailed`, etc.). Each note carries a direction tag: `under-report` means the emitted flow is real and the result set is a lower bound; `over-report` means widening dropped a guard; `bail` means analysis aborted before producing a trustworthy result. `--require-converged` in the CLI drops over-report and bail notes for strict gates.

### Triage

Each finding carries a triage state: `open`, `investigating`, `false_positive`, `accepted_risk`, `suppressed`, or `fixed`. The triage page bulk-updates them and shows the audit trail.

Changing status keeps each finding’s note, including during bulk updates. Clear the note in its editor to remove it. If two project paths share a legacy triage database, Nyx blocks project-specific edits because those records have no project identifier.

<p align="center"><img src="assets/screenshots/docs/serve-triage.png" alt="Nyx triage page: 13 findings need attention, severity breakdown, Findings/Suppression rules/Audit log tabs, rule chips, Investigate buttons" width="900"/></p>

State writes are persisted to SQLite immediately, and (when `[server].triage_sync = true`, default on) mirrored to `.nyx/triage.json` in the project root. Commit that file:

```bash
git add .nyx/triage.json
```

It carries decisions across machines so a teammate's local scan reflects yours. The format is documented in [`src/server/triage_sync.rs`](https://github.com/nyx-sec/nyx/blob/master/src/server/triage_sync.rs); the schema is stable and round-trip-safe with `nyx serve` re-imports.

### Explorer

Explorer shows source from the working tree and symbols from the project's scan index. Folder counts, symbols, and findings refresh when a scan completes. Graph views load their function data on demand.

Select a function in **Symbols** to see which inputs the index traced to its return value. Nyx reads the selected function's saved summary on demand.

<p align="center"><img src="assets/screenshots/docs/serve-explorer.png" alt="Nyx explorer: file tree with per-file finding counts, syntax-highlighted Python source with red sink marker on the os.system line, file-summary right rail with findings" width="900"/></p>

The path query string preselects a file: `/explorer?file=src/handler.rs`.

### Scans and compare

Past runs are persisted when `[runs].persist = true` (off by default to avoid disk growth on heavy users). When persistence is on, `/scans` lists historical runs.

<p align="center"><img src="assets/screenshots/docs/serve-scans.png" alt="Nyx scans list: completed scan run with root, duration, finding count, languages, and started timestamp" width="900"/></p>

Each run drills into a detail page with files scanned, findings count, duration, languages, and a per-pass timing breakdown.

Full, CFG, and taint scans started from the UI build the index on first use and reuse it on later runs. In **Metrics**, “Files with reused summaries” counts files that skipped summary extraction. “Pass 2 analysis groups” shows how much analysis was reused or run again. Mutually dependent files can form one group. Older scans show the counters they recorded.

The next UI scan refreshes the index after a CLI scan or an interrupted index update. Adding or removing JavaScript or TypeScript files can also trigger a refresh because it can change which file an import resolves to. AST-only scans rebuild their summaries each time.

<p align="center"><img src="assets/screenshots/docs/serve-scan-detail.png" alt="Nyx scan detail: Summary tab with files scanned, findings, duration, languages; Details panel with Scan ID, Root, Engine version, started/finished timestamps; Timing breakdown bar showing Walk/Pass 1/Call Graph/Pass 2/Post" width="900"/></p>

Compare two scans to see which findings appeared, disappeared, or returned. In **Trace Diff**, select a finding with a unique match and a saved trace in both completed runs. The view shows changed steps in trace order and folds the common steps. Select a step to read its recorded evidence.

The retention cap is `[runs].max_runs` (default 100). Each run can also optionally save its log and stdout (`save_logs`, `save_stdout`); both are off by default. Code snippets are saved (`save_code_snippets = true`); turn off if storage is tight.

### Rules

Every rule the engine knows about, built-in plus user-added. Each row shows the matchers, kind (source / sanitiser / sink), capability, language, and how many findings it produced in the latest scan. Filter by language, by kind, or by free text.

<p align="center"><img src="assets/screenshots/docs/serve-rules.png" alt="Nyx rules page: 218 rules with language/kind dropdowns and a matcher search; rows showing rule title, language, kind (SOURCE/SANITIZER/SINK), cap, and finding count" width="900"/></p>

User-added rules can be deleted from this page; built-ins are immutable. Built-ins live in `src/labels/<lang>.rs` and `src/patterns/<lang>.rs`; user-added entries write to `nyx.local`.

### Config

A live config editor. Reads the merged config (`nyx.conf` + `nyx.local`), lets you flip switches and add custom source / sanitizer / sink rules, and writes back to `nyx.local`. Changes apply to the next scan; the running server uses its initial config snapshot.

<p align="center"><img src="assets/screenshots/docs/serve-config.png" alt="Nyx config page: General settings (analysis mode, max file size, excluded extensions, attack-surface ranking), Triage Sync toggle, Sources section with language/matcher/capability dropdowns and a per-language matcher table" width="900"/></p>

The custom-rule form picks a language, a matcher (function or property name), and a capability. The capability list matches the `Cap` bitflags the taint engine uses; see [rules.md](rules.md#capability-list-for-custom-rules) for what each one means.

## API surface

For tooling, the JSON endpoints under `/api/` are stable enough to script against. The full route map lives in [`src/server/routes/mod.rs`](https://github.com/nyx-sec/nyx/blob/master/src/server/routes/mod.rs). Mutating endpoints require the `x-nyx-csrf` header (read it from `GET /api/health`).

## Disabling

If you don't want the UI for a project, set:

```toml
[server]
enabled = false
```

`nyx serve` will refuse to start. The CLI continues to work.
