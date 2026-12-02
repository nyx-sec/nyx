# Privacy, execution boundaries, and release trust

Install a verified binary, then use a static-only scan when you need an
offline workflow.

```sh
nyx scan . --no-verify --format sarif > nyx.sarif
```

## What the scanner reads and writes

Static analysis reads supported files and project metadata in the scan
target. Relevant manifests help it identify frameworks and resolve project
calls. The scanner has no account requirement, source upload or product
telemetry in its static workflow. Normal static scanning can run without
network access after installation.

Indexed scans use a local SQLite database whose path is reported by
`nyx index status .`. The loopback dashboard can keep scan history and logs.
Review decisions can be stored in `.nyx/triage.json` when triage sync is
enabled. Reports and logs can include paths, snippets and other source
context. Publishing an artifact or uploading SARIF to GitHub shares that
report. See the [dashboard guide](serve.md) and [output fields](output.md).

## When verification executes code

The standard build can prepare and execute a generated harness for an
eligible finding. The default backend selection prefers Docker when
available and can select a host process backend otherwise. Docker can fetch
a sandbox image. Sandboxed execution ordinarily blocks outbound network
access in Docker, with a controlled loopback path for defined verification
checks. Host-side preparation and the process backend have different
boundaries. Linux, macOS and Windows do not provide identical isolation.

Use `--no-verify` for untrusted checkout scans. Use a disposable,
appropriately isolated environment for any review that executes code.
See the [backend, network, and resource controls](dynamic.md#sandbox-backends).

## Release and project controls

The GitHub release workflow publishes checksums, Sigstore signatures, GitHub
build attestations and a CycloneDX SBOM. The same-job Linux reproducibility
check is advisory. CI runs dependency policy checks, fuzzing has a dedicated
workflow, and funding and code ownership are documented in the project.
Reports about the scanner itself use private GitHub advisories.

[Verify downloads](installation.md#verify-the-download) ·
[Release workflow](https://github.com/nyx-sec/nyx/blob/master/.github/workflows/release-build.yml) ·
[Scorecard workflow](https://github.com/nyx-sec/nyx/blob/master/.github/workflows/scorecard.yml) ·
[Security policy](https://github.com/nyx-sec/nyx/security/policy)
