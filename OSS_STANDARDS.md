# InnodataAgenticResearch Open-Source Engineering Standards

> **Core Invariant:** *Prompts drift. Infrastructure is law.* Any defect or security hazard that should never recur must be encoded as a deterministic `shac` Starlark check with a `testing.run(...)` unit test.

This document is the canonical standard for every public repository under [`InnodataAgenticResearch`](https://github.com/InnodataAgenticResearch).

---

## 1. Repository Governance & Community Baseline

Every public repository MUST have:

| Artifact | Requirement |
| --- | --- |
| `LICENSE` | Verbatim OSI-approved license (`Apache-2.0` or `MIT`), detected cleanly by GitHub (`spdx_id != NOASSERTION`). |
| `README.md` | Plain-English explanation of what the project does, why to use it, quickstart, and concrete usage example. |
| `AGENTS.md` & `STANDARDS.md` | Canonical agent/contributor contract (note: `HERMES.md` / `.hermes.md` are forbidden by policy to prevent split instructions). |
| `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` | Repo-specific override or inherited from `InnodataAgenticResearch/.github`. |
| `.github/CODEOWNERS` | Explicit maintainer ownership (`* @dannyzen-innodata` or maintainer team). |
| Issue & PR templates | Inherited from `InnodataAgenticResearch/.github` or customized in `.github/`. |
| GitHub Repository Settings | Clean description, discovery topics, Wiki & unused Projects disabled, `main` branch protection enabled (`strict: true`, >=1 review, force-push & deletion disabled), **Secret Scanning**, **Push Protection**, and **Dependabot Security Updates** enabled. |

---

## 2. Deterministic Testing & Code Quality

- **100.00% line & branch coverage** (`pytest -p randomly --cov --cov-branch --cov-fail-under=100`, run twice in a row to prove order-independent determinism).
- **Zero `unittest.mock`:** Inject deterministic fakes (`CommandRunner`, `HealthProber`, `tmp_path`, recorded fixtures). No real network calls, wall-clock dependence, or `time.sleep` in unit tests.
- **Zero warnings:** Strict formatting, linting, and typing (`ruff format --check`, `ruff check`, `mypy --strict`, `nixfmt --check`, `statix`, `deadnix`).
- **Reasoned suppressions only:** Every `# pragma: no cover`, `# type: ignore`, or `# noqa` MUST include `- <reason>` on the same line.
- **TDD bug fixes:** Every bug fix or security patch lands with a regression test that failed before the fix.

---

## 3. Supply-Chain & Security Controls

1. **40-character SHA-pinned GitHub Actions:** Every external `uses:` in `.github/workflows/*.yml` MUST pin a full 40-character commit SHA with `# vX.Y.Z` comment and `persist-credentials: false` on `actions/checkout`.
2. **Least-privilege permissions:** Top-level `permissions: {}` or `permissions: contents: read`; elevate per job only as required.
3. **No `secrets.*` inside workflow `if:` conditionals:** Gate on `vars.*` or job `env:` instead (enforced by `no_secrets_in_workflow_if_conditionals`).
4. **Hash-pinned CI / locked dependencies:** Python CI requirements use `--require-hashes` or frozen lockfiles; Nix inputs are locked in `flake.lock`.
5. **Security CI gates (required on `main`):**
   - **Trivy filesystem scan:** `vuln,secret,misconfig`, `CRITICAL,HIGH`, `ignore-unfixed: true`, `exit-code: "1"`.
   - **CodeQL SAST:** Static security analysis (`Analyze (python)` required on `main` for Python repos).
   - **OpenSSF Scorecard:** Continuous supply-chain posture scoring with SARIF upload (`.github/workflows/scorecard.yml`).
   - **Fuzzing:** Seeded Hypothesis property tests + ClusterFuzzLite (`.clusterfuzzlite/`).
   - **Signed Releases:** Sigstore + SLSA `.intoto.jsonl` provenance attached to every tagged release.

---

## 4. Dogfooded `shac` Policy Ratchet

Every public repository ships `shac.star`, `shac.textproto` (`allow_network: false`), `checks/policy.star`, and `checks/policy_test.star`. The canonical org baseline lives in [`checks/org_policy.star`](checks/org_policy.star) and covers:

- `no_unpinned_github_actions`
- `no_secrets_in_workflow_if_conditionals`
- `no_secrets_or_env_files`
- `no_tracked_beads`
- `no_unittest_mock_in_tests`
- `no_unexplained_pragma_or_disable`
- `no_shell_true`
- `no_heap_limit_bandaids`
- `no_hermes_md`
- `gate_integrity_invariants`
- `automated_pr_blast_radius`

---

## 5. Automated Dependency Updates & Two-Identity Auto-Merge

Public repositories stay current via self-hosted OSS Renovate (`renovatebot/github-action` + Nix `flake.lock` updates) and `automerge-review.yml` gated by `shac-mcp` (`automated_pr=true`) and two separate GitHub identities (`UPDATER_APP_*` + `REVIEWER_APP_*`). See [`docs/AUTOMATION_CREDENTIALS.md`](docs/AUTOMATION_CREDENTIALS.md) for the one-time org-level credential setup.

---

## 6. Clean History Before Publication

Before flipping any private repository to public:
- Audit all tracked files AND git history for internal URLs, ticket IDs, private repo lists, personal paths, and transcripts.
- If legacy private commits contain sensitive data, **rename/archive the private repository and create a fresh repository** pushed with a single clean root commit (never rely on force-pushing in-place on GitHub, as `PushEvent` logs retain old commit SHAs).
