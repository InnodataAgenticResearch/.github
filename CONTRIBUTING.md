# Contributing to Innodata Agentic Research

Thank you for contributing! All public repositories in `InnodataAgenticResearch` follow our canonical [Open-Source Engineering Standards](OSS_STANDARDS.md).

## Quality Gates

Every pull request must pass all repository checks before merge:

1. **Formatting & Linting:** Zero warnings (`ruff format --check`, `ruff check`, `nixfmt --check`, `statix`, `deadnix`).
2. **Strict Typing:** `mypy --strict` (or language-equivalent strict mode) with zero errors.
3. **100% Deterministic Line & Branch Coverage:** Tests must run cleanly twice in randomized order with zero `unittest.mock`, no real network calls, and no wall-clock/sleep dependence.
4. **Policy Checks (`shac`):** `shac test` and `shac check --all` must pass. Every bug fix should ship with a regression test (and, for recurring failure patterns, a `checks/policy.star` rule).
5. **Security Gates:** Trivy (`vuln,secret,misconfig`), CodeQL, and 40-character commit-SHA-pinned GitHub Actions.

## Pull Request Process

1. Fork the repository and create a branch from `main`.
2. Keep diffs focused and minimal; include tests for every behavior change or fix.
3. Run `nix flake check -L` (or the repository's documented `just check` / `pytest` commands).
4. Open a pull request describing the motivation, changes, and verification output.

## License

Contributions are submitted under the license of the target repository (see each repository's `LICENSE` file).
