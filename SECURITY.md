# Security Policy

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Instead, report vulnerabilities privately using **GitHub Security Advisories** (`Security -> Advisories -> Report a vulnerability`) on the affected repository under `InnodataAgenticResearch`.

Please include:

- Affected repository, version/commit, and component.
- Minimal reproduction steps or proof-of-concept inputs.
- Potential security impact and any suggested remediation.

We aim to acknowledge reports within 3 business days and coordinate remediation and disclosure with the reporter.

## Organization Security Baseline

All public repositories in `InnodataAgenticResearch` enforce:

- Full 40-character commit-SHA pinning on GitHub Actions (`persist-credentials: false`).
- Trivy (`vuln,secret,misconfig` at `CRITICAL,HIGH`, hard-fail `exit-code: "1"`).
- CodeQL static analysis, ClusterFuzzLite / property fuzzing, and OpenSSF Scorecard.
- GitHub Secret Scanning, Push Protection, Dependabot Security Updates, and protected `main` branches.
- Sigstore + SLSA provenance attestations on published release artifacts.
