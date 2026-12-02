# `nyx serve`: the browser UI

The CLI is fine for CI. For triage, you want context: the source snippet, the dataflow path, the history of how a finding has moved across scans, and a place to record decisions that survive the next run. `nyx serve` boots a local React UI bound to loopback.

```bash
nyx serve                         # opens http://localhost:9700 in your default browser
nyx serve ./my-project            # serve a specific project root
nyx serve --port 9750             # override port
nyx serve --no-browser            # don't auto-open
```

Set persistent server options under `[server]` in `nyx.local`.

```mermaid
flowchart LR
    Scan["Start scan in browser"] --> Cache["SQLite project index<br/>scan results and history"]
    Cache --> Serve["nyx serve<br/>loopback API and embedded React UI"]
    Serve --> Review["Review findings<br/>flow, evidence, history"]
    Review --> Triage["Update triage state<br/>investigate, suppress, accept, fix"]
    Triage --> Sync[".nyx/triage.json<br/>optional repo-synced state"]
    Sync --> Cache
```

Starting a scan from the UI runs dynamic verification on `Confidence >= Medium`
findings by default. Check "Skip dynamic verification" in the scan modal to get
a fast static-only result. See [Dynamic verification](dynamic.md) for details.

<p align="center"><img src="assets/screenshots/docs/serve-overview.png" alt="The ledger-service overview shows its health score, recent finding counts, and changes since the previous scan." width="900"/></p>

## Local storage

Release binaries include the browser app. It reads scan results and triage decisions from the local server. The project’s SQLite index holds scan history. When triage sync is enabled, Nyx also writes decisions to `.nyx/triage.json` in the project root.

Static scans and browser review run on your machine without an account. Run `nyx index status .` to locate the project index. Dynamic verification can keep a local event log and cache artifacts, and its Docker backend may fetch toolchain images. [Privacy and trust](privacy.md) · [Dynamic verification storage](dynamic.md#event-log)

## Local API access

The server accepts loopback addresses only. Every request needs a loopback `Host` header. A port in that header must match the listening port. Mutating requests with an external origin are rejected.

Local API clients get the per-process `csrf_token` from `GET /api/session` and send it in the `x-nyx-csrf` header on mutations. `GET /api/health` returns the server status, version, and active scan root. [Request checks](https://github.com/nyx-sec/nyx/blob/master/src/server/security.rs) · [API routes](https://github.com/nyx-sec/nyx/tree/master/src/server/routes)

## Pages

| Path | Page |
|---|---|
| `/` | Overview |
| `/findings` | Findings list |
| `/targets/:targetId/scans/:scanId/findings/:id` | Finding in a specific project and scan |
| `/triage` | Triage |
| `/explorer` | Explorer |
| `/surface` | Surface map |
| `/scans` | Scan history |
| `/scans/:id` | Scan detail |
| `/scans/compare/:left/:right` | Compare scans |
| `/rules`, `/rules/:id` | Rule catalog and selected rule |
| `/config` | Configuration |
| `/debug/call-graph`, `/debug/summaries` | Call graph and function summaries |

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

The findings list is filterable by severity, confidence, category, language, rule ID, triage state, and verification result.

Finding detail shows the selected run and up to seven earlier runs for the same project. The history strip distinguishes a matching finding, a scan that did not report it, and unavailable evidence. A unique match opens the finding saved in that run.

<p align="center"><img src="assets/screenshots/docs/serve-findings-list.png" alt="Findings in storage.ts and network/httpClient.ts are listed with severity and source locations." width="900"/></p>

Open a finding to review its recorded evidence. For a data flow, follow the source and sink locations, including steps in other files. Use the status and note controls to record a decision. Remediation guidance appears when available.

<p align="center"><img src="assets/screenshots/docs/serve-finding-detail.png" alt="Recorded flow in storage.ts shows the path from req.body.path to readFile, with source lines for both steps." width="900"/></p>

Analysis notes describe precision limits. `UnderReport` means the scan may have missed paths. `OverReport` means the analysis may have admitted extra paths. `Bail` records an early exit. The CLI’s `--require-converged` filter excludes findings with over-report or bail notes.

### Triage

Each finding carries a triage state: `open`, `investigating`, `false_positive`, `accepted_risk`, `suppressed`, or `fixed`. The triage page bulk-updates them and shows the audit trail.

Changing status keeps each finding’s note, including during bulk updates. Clear the note in its editor to remove it. If two project paths share a legacy triage database, Nyx blocks project-specific edits because those records have no project identifier.

<p align="center"><img src="assets/screenshots/docs/serve-triage.png" alt="The triage queue shows the readFile finding in storage.ts marked as investigating." width="900"/></p>

State writes are persisted to SQLite immediately, and (when `[server].triage_sync = true`, default on) mirrored to `.nyx/triage.json` in the project root. Commit that file:

```bash
git add .nyx/triage.json
```

It carries decisions across machines so a teammate's local scan reflects yours. The format is documented in [`src/server/triage_sync.rs`](https://github.com/nyx-sec/nyx/blob/master/src/server/triage_sync.rs); the schema is stable and round-trip-safe with `nyx serve` re-imports.

### Explorer

Explorer shows source from the working tree and symbols from the project's scan index. Folder counts, symbols, and findings refresh when a scan completes. Graph views load their function data on demand.

Select a function in **Symbols** to see which inputs the index traced to its return value. Nyx reads the selected function's saved summary on demand.

<p align="center"><img src="assets/screenshots/docs/serve-explorer.png" alt="Explorer shows network/httpClient.ts selected in Hotspots, with the fetch call highlighted beside its finding." width="900"/></p>

The path query string preselects a file: `/explorer?file=src/handler.rs`.

### Scans and compare

Start scans in the browser to populate **Scans**. The server saves their results, metrics and available logs when the project database is available. Running `nyx scan` in a terminal does not add an entry to browser history.

<p align="center"><img src="assets/screenshots/docs/serve-scans.png" alt="Scan history shows three completed ledger-service runs with durations and finding counts." width="900"/></p>

Each run drills into a detail page with files scanned, findings count, duration, languages, and a per-pass timing breakdown.

Full, CFG, and taint scans started from the UI build the index on first use and reuse it on later runs. In **Metrics**, “Files with reused summaries” counts files that skipped summary extraction. “Pass 2 analysis groups” shows how much analysis was reused or run again. Mutually dependent files can form one group. Older scans show the counters they recorded.

The next UI scan refreshes the index after a CLI scan or an interrupted index update. Adding or removing JavaScript or TypeScript files can also trigger a refresh because it can change which file an import resolves to. AST-only scans rebuild their summaries each time.

<p align="center"><img src="assets/screenshots/docs/serve-scan-detail.png" alt="The latest ledger-service scan summary shows files scanned, findings, and time spent in each analysis phase." width="900"/></p>

Compare two scans to see which findings appeared, disappeared, or returned. In **Trace Diff**, select a finding with a unique match and a saved trace in both completed runs. The view shows changed steps in trace order and folds the common steps. Select a step to read its recorded evidence.

### Rules

Search the catalog or filter by language, kind, enabled state and custom rules. Select a rule to inspect its matchers, capability and settings.

<p align="center"><img src="assets/screenshots/docs/serve-rules.png" alt="The rule catalog shows Path Traversal / Arbitrary File Access selected, with its rule ID and capability." width="900"/></p>

The catalog can toggle rules and copy eligible built-in rules into custom rules. Manage custom entries from **Config → Custom Rules**.

### Config

Inspect effective settings, edit custom rules and profiles, or edit `nyx.local` directly in the **Raw nyx.local** tab. Saving through the UI updates the server’s configuration for subsequent scans.

<p align="center"><img src="assets/screenshots/docs/serve-config.png" alt="The configuration overview shows the theme, triage sync, and effective scanner settings." width="900"/></p>

The custom-rule form picks a language, a matcher (function or property name), and a capability. The capability list matches the `Cap` bitflags the taint engine uses; see [rules.md](rules.md#capability-list-for-custom-rules) for what each one means.
