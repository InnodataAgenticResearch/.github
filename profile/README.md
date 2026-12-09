# Innodata Agentic Research

> **Prompts drift. Infrastructure is law.**

Open-source developer infrastructure, Model Context Protocol (MCP) servers, and hermetic policy tooling for autonomous coding agents.

## Public Repositories

- **[`shac-mcp`](https://github.com/InnodataAgenticResearch/shac-mcp)** — Zero-dependency MCP server for Google's [`shac`](https://github.com/shac-project/shac) Starlark check runner. Turns code-review postmortems into monotonic, unit-tested repository policy checks.
- **[`zoekt-mcp`](https://github.com/InnodataAgenticResearch/zoekt-mcp)** — M365-authenticated MCP server for Sourcegraph Zoekt code search (FastMCP, Nix/`shac`, 100% branch coverage).

## Engineering & Security Standards

Every public repository in this organization follows our canonical [**Open-Source Engineering Standards**](https://github.com/InnodataAgenticResearch/.github/blob/main/OSS_STANDARDS.md):

- **100% deterministic line & branch test coverage** (zero `unittest.mock`, randomized order, reproducible across runs).
- **Dogfooded `shac` Starlark policy checks** (`checks/policy.star` + `checks/policy_test.star`) so resolved incidents cannot recur.
- **Supply-chain hardening:** 40-character commit-SHA-pinned GitHub Actions, hash-pinned dependency locks, Trivy (`vuln,secret,misconfig`), CodeQL SAST, ClusterFuzzLite fuzzing, OpenSSF Scorecard, and Sigstore/SLSA signed releases.

## Security

Please report vulnerabilities privately via GitHub Security Advisories on the affected repository. See our organization [**Security Policy**](https://github.com/InnodataAgenticResearch/.github/blob/main/SECURITY.md).
