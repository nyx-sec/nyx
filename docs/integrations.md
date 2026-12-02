# Run Nyx in CI and pre-commit checks

Run the same static scan locally and on a CI runner. Start by collecting
reports, then select a severity threshold after reviewing the baseline.

```sh
nyx scan . --no-verify --format sarif --fail-on HIGH > nyx.sarif
```

The report is written before a threshold returns exit code `1`. Without a
threshold, ordinary findings do not fail the command. Inspect stderr for
configuration errors, I/O failures or invalid options.

## GitHub Actions and SARIF

The [Code Scanning workflow](output.md#github-code-scanning-integration)
installs Nyx with `nyx-sec/nyx` and uploads its SARIF separately. The action's
`version` input pins the binary. Use `args: --no-verify` for static-only
CI. Uploading SARIF requires Code Scanning to be enabled and the upload
step to have the required permissions. Keep scanning and report upload
as separate steps when you enable a severity gate.
[GitHub Marketplace](https://github.com/marketplace/actions/nyx-security-scanner)

## GitLab CI

Use a Linux runner with a verified Nyx binary on `PATH`. This example keeps
SARIF as a downloadable artifact, including when the severity gate fails.

```yaml
nyx:
  stage: test
  script:
    - nyx --version
    - nyx scan . --no-verify --format sarif --fail-on HIGH > nyx.sarif
  artifacts:
    when: always
    paths:
      - nyx.sarif
```

## Pre-commit

Install Nyx on each developer's `PATH`. A local hook scans the repository
so imports remain visible to cross-file analysis.

```yaml
repos:
  - repo: local
    hooks:
      - id: nyx
        name: Nyx static analysis
        entry: nyx scan . --no-verify --fail-on HIGH
        language: system
        pass_filenames: false
```

This scans the working directory, which can include unstaged changes. Use CI
as the authoritative gate for the committed revision.

## Machine-readable output

```sh
nyx scan . --no-verify --format json --quiet > nyx.json
```

JSON exposes findings in `findings[]`. SARIF 2.1.0 includes rules, locations
and available evidence. Review destination access before uploading either
report, since paths, snippets and third-party code can appear in results.

[Installation and artifact verification](installation.md) ·
[CLI options](cli.md) · [Output formats](output.md) · [Configuring a scan](configuration.md)
