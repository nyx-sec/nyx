# Nyx and SonarQube

SonarQube combines a scanner and a self-hosted service for quality gates, code quality, security findings, and review. Community Build and the commercial Server editions have separate feature sets. SonarSource lists taint-based injection detection for supported languages in Developer edition and above. Nyx runs from a source directory and offers a local review UI and SARIF export. [SonarQube editions](https://www.sonarsource.com/products/sonarqube/downloads/) · [Nyx browser workflow](../serve.md)

## Decide where findings will be reviewed

Use SonarQube when your team already relies on centralized quality gates, project history, or quality profiles. For Nyx, run `nyx scan . --no-verify --format sarif > nyx.sarif` to produce a standalone report. SonarQube documents a SARIF import property if you want to assess Nyx as another source of issues in an existing installation. Keep the two rule sets distinct when triaging and verify how the installed SonarQube edition treats imported severity, issue lifecycle, and quality gates. [SonarQube SARIF import](https://docs.sonarsource.com/sonarqube-server/analyzing-source-code/importing-external-issues/importing-issues-from-sarif-reports) · [Nyx output](../output.md)

SonarQube Community Build's core is LGPLv3 and its bundled analyzers use the Sonar Source-Available License. Nyx is GPL-3.0-or-later. Compare rule and language coverage against the specific SonarQube edition and analysis profile you run. [SonarSource license](https://www.sonarsource.com/license/) · [Nyx coverage](../language-maturity.md) · [Tool and version overview](../competitive-comparison.md)
