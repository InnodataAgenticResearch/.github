# InnodataAgenticResearch `.github`

Organization-wide default community health files, canonical open-source standards, reusable GitHub Actions workflows, and shared [`shac`](https://github.com/shac-project/shac) Starlark policy checks for [`InnodataAgenticResearch`](https://github.com/InnodataAgenticResearch).

## Contents

- **Org Profile:** [`profile/README.md`](profile/README.md) — Public organization overview.
- **Canonical Standards:** [`OSS_STANDARDS.md`](OSS_STANDARDS.md) — Single source of truth for all public repositories in `InnodataAgenticResearch`.
- **Automation Credentials Guide:** [`docs/AUTOMATION_CREDENTIALS.md`](docs/AUTOMATION_CREDENTIALS.md) — One-time org-level GitHub App / token setup for self-hosted Renovate and two-identity auto-merge.
- **Org-Wide Default Community Health Files:** [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), [`SECURITY.md`](SECURITY.md), [`ISSUE_TEMPLATE/`](ISSUE_TEMPLATE/), and [`PULL_REQUEST_TEMPLATE.md`](PULL_REQUEST_TEMPLATE.md) (automatically inherited by any `InnodataAgenticResearch` repository that does not define its own override).
- **Canonical Shared `shac` Policy Library:** [`api.star`](api.star) (loadable via `shac` `v0.1.70+` commit-SHA `requirements` as `load("@org-policy//api.star", "register_org_policy_checks")`), [`checks/org_policy.star`](checks/org_policy.star), and [`checks/org_policy_test.star`](checks/org_policy_test.star), dogfooded hermetically via [`flake.nix`](flake.nix) (`nix flake check -L`).
- **Reusable Workflows (40-char SHA-pinned):**
  - `.github/workflows/reusable-trivy.yml` — Trivy `vuln,secret,misconfig` (`CRITICAL,HIGH`, hard-fail)
  - `.github/workflows/reusable-scorecard.yml` — OpenSSF Scorecard + SARIF upload
  - `.github/workflows/reusable-codeql-python.yml` — CodeQL Python SAST
  - `.github/workflows/reusable-renovate-nix.yml` — Host-Nix Renovate with `shac` `postUpgradeTasks`
  - `.github/workflows/reusable-shac-automerge.yml` — Two-identity `shac-mcp` `v0.5.0` policy review & unattended squash auto-merge
  - `.github/workflows/reusable-runtime-docs-sync.yml` — Scheduled `shac_sync_docs` drift audit for `AGENTS.md` & architecture docs

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
