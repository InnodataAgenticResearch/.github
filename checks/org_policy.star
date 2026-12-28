"""Canonical organization-wide `shac` Starlark policy checks for InnodataAgenticResearch."""

_PROTECTED_AUTOMATED_PR_EXACT_PATHS = (
    "shac.star",
    "shac.textproto",
    "AGENTS.md",
    "STANDARDS.md",
    "OSS_STANDARDS.md",
    "SECURITY.md",
    "LICENSE",
    ".github/CODEOWNERS",
    "renovate.json",
    ".trivyignore.yaml",
)

_POLICY_SOURCE_PATHS = (
    "checks/org_policy.star",
    "checks/org_policy_test.star",
    "checks/policy.star",
    "checks/policy_test.star",
)

def no_unpinned_github_actions(ctx):
    """Every external `uses:` in `.github/workflows/*.yml` must pin a 40-char commit SHA."""
    for path in ctx.scm.affected_files():
        if not path.startswith(".github/workflows/") or not (path.endswith(".yml") or path.endswith(".yaml")):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            m = ctx.re.match(r"^\s*-?\s*uses:\s*([^\s#]+)", line)
            if not m:
                continue
            ref = m.groups[1]
            if ref.startswith("./"):
                continue
            if not ctx.re.match(r"^[^@]+@[0-9a-f]{40}$", ref):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "GitHub Action '%s' must be pinned to a full 40-character commit SHA." % ref,
                )

def no_unpinned_workflow_flake_refs(ctx):
    """Every `github:<owner>/<repo>` Nix flake reference in `.github/workflows/*.yml` must pin a 40-char SHA."""
    for path in ctx.scm.affected_files():
        if not path.startswith(".github/workflows/") or not (path.endswith(".yml") or path.endswith(".yaml")):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if ctx.re.match(r"^\s*#", line):
                continue
            m = ctx.re.match(r".*(github:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^\s\"'#]+)?(?:#[^\s\"']+)?).*", line)
            if not m:
                continue
            flake_ref = m.groups[1]
            if not ctx.re.match(r"^github:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[0-9a-f]{40}(?:#.+)?$", flake_ref):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Workflow Nix flake reference '%s' must pin a full 40-character commit SHA." % flake_ref,
                )

def no_secrets_in_workflow_if_conditionals(ctx):
    """Forbid `secrets.*` inside GitHub Actions `if:` expressions (rejected at workflow parse time)."""
    for path in ctx.scm.affected_files():
        if not path.startswith(".github/workflows/") or not (path.endswith(".yml") or path.endswith(".yaml")):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if ctx.re.match(r"^\s*-?\s*if:\s*.*\bsecrets\.[A-Za-z_]", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "GitHub Actions forbids `secrets.*` directly in `if:` conditionals; gate on `vars.*` or job `env:` instead.",
                )

def _strip_inline_comment(raw_line):
    """Strip full-line or quote-aware trailing YAML/shell '#...' comments while preserving tokens like nixpkgs#renovate."""
    stripped = raw_line.lstrip()
    if stripped.startswith("#"):
        return ""
    in_sq = False
    in_dq = False
    escaped = False
    for i in range(len(raw_line)):
        ch = raw_line[i]
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_dq:
            escaped = True
            continue
        if ch == "'" and not in_dq:
            if in_sq or i == 0 or raw_line[i - 1] in (" ", "\t", ":", "=", ",", "[", "(", "{"):
                in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            if raw_line[i - 1] in (" ", "\t"):
                return raw_line[:i].rstrip()
    return raw_line.rstrip()

def no_unsafe_renovate_runner_config(ctx):
    """Block credential-exposure settings in self-hosted Renovate workflows and presets."""
    for path in ctx.scm.affected_files():
        is_wf = path.startswith(".github/workflows/") and (path.endswith(".yml") or path.endswith(".yaml"))
        name = path.rsplit("/", 1)[-1]
        is_shared_preset = name == "renovate-org-preset.json"
        is_renovate_cfg = is_shared_preset or name in (
            "renovate.json",
            "renovate.json5",
            ".renovaterc",
            ".renovaterc.json",
        )
        if not (is_wf or is_renovate_cfg):
            continue
        text = str(ctx.io.read_file(path))
        lines = text.splitlines()
        active_lines = []
        has_target_repo_input = False
        has_org_prefix_guard = False
        has_autodiscover_false = False
        has_repositories_key = False
        has_scoped_renovate_repos_env = False
        has_unscoped_renovate_repos_env = False
        for idx, raw_line in enumerate(lines, 1):
            clean_line = _strip_inline_comment(raw_line) if is_wf else raw_line.rstrip()
            if not clean_line.strip():
                continue
            active_lines.append((idx, clean_line))
            if "TARGET_REPO_INPUT" in clean_line:
                has_target_repo_input = True
            if "^InnodataAgenticResearch/" in clean_line:
                has_org_prefix_guard = True
            if ctx.re.match(r'^\s*(export\s+)?("autodiscover"|autodiscover|RENOVATE_AUTODISCOVER)\s*[:=]\s*[\'"]?false[\'"]?\s*,?\s*$', clean_line):
                has_autodiscover_false = True
            if ctx.re.match(r'^\s*("repositories"|repositories)\s*:\s*\S+.*', clean_line):
                has_repositories_key = True
            if ctx.re.match(r'^\s*(export\s+)?RENOVATE_REPOSITORIES\s*[:=]\s*.*', clean_line):
                if (
                    ctx.re.match(r'^\s*(export\s+)?RENOVATE_REPOSITORIES\s*[:=]\s*[\'"]?\$\{\{\s*github\.repository\s*\}\}[\'"]?\s*$', clean_line) or
                    ctx.re.match(r'^\s*(export\s+)?RENOVATE_REPOSITORIES\s*[:=]\s*[\'"]?InnodataAgenticResearch/[A-Za-z0-9._-]+[\'"]?\s*$', clean_line)
                ):
                    has_scoped_renovate_repos_env = True
                else:
                    has_unscoped_renovate_repos_env = True
        if is_wf and has_target_repo_input and not has_org_prefix_guard:
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Workflows accepting TARGET_REPO_INPUT must enforce '^InnodataAgenticResearch/' org-prefix validation before invoking gh api or Renovate.",
            )
        has_org_scoped_repo_list = (
            not has_unscoped_renovate_repos_env and
            (has_scoped_renovate_repos_env or (has_repositories_key and has_org_prefix_guard))
        )
        has_unscoped_fork_processing = is_wf and not (has_autodiscover_false and has_org_scoped_repo_list)
        for idx, line in active_lines:
            if ctx.re.match(r'.*("autodiscover"|autodiscover|RENOVATE_AUTODISCOVER)\s*[:=]\s*[\'"]?true[\'"]?\b.*', line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Self-hosted Renovate must keep autodiscover disabled and use an explicit InnodataAgenticResearch repository allowlist.",
                )
            if (is_shared_preset or has_unscoped_fork_processing) and ctx.re.match(r'.*("forkProcessing"|forkProcessing|RENOVATE_FORK_PROCESSING)\s*[:=]\s*[\'"]?(enabled|true)[\'"]?\b.*', line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Workflows enabling forkProcessing must explicitly set autodiscover: false with an org-scoped repository list, and shared presets must not force global forkProcessing.",
                )
            if ctx.re.match(r'.*("exposeAllEnv"|exposeAllEnv|RENOVATE_EXPOSE_ALL_ENV)\s*[:=]\s*[\'"]?true[\'"]?\b.*', line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Self-hosted Renovate must never set exposeAllEnv=true; keep runner secrets isolated from postUpgradeTasks.",
                )
            if ctx.re.match(r'.*("internalHostAccess"|internalHostAccess|RENOVATE_INTERNAL_HOST_ACCESS)\s*[:=]\s*[\'"]?allow[\'"]?\b.*', line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Self-hosted Renovate must block internalHostAccess ('block') to prevent SSRF against internal runner endpoints.",
                )
            if is_wf and ctx.re.match(r'.*\bgh\s+api\b.*-X\s+PATCH\s+["\']?repos/.*', line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Workflows must not mutate repository settings via 'gh api -X PATCH repos/...', which forces automation tokens to carry Administration:write scope.",
                )

def no_secrets_or_env_files(ctx):
    """Forbid tracked `.env` secret files or private key files."""
    for path in ctx.scm.affected_files():
        name = path.rsplit("/", 1)[-1]
        if (
            name == ".env" or
            (name.startswith(".env.") and name not in (".env.example", ".env.sample", ".env.template")) or
            name.endswith(".pem") or
            name.endswith(".key")
        ):
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Do not commit secret/environment file '%s'." % path,
            )

def no_tracked_beads(ctx):
    """Keep `.beads/` issue tracking directories strictly local and untracked."""
    for path in ctx.scm.affected_files():
        if path == ".beads" or path.startswith(".beads/"):
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Do not track `.beads/` files in git.",
            )

def no_unittest_mock_in_tests(ctx):
    """Tests must use deterministic fakes/dependency injection, never `unittest.mock`."""
    for path in ctx.scm.affected_files():
        if not path.startswith("tests/") or not path.endswith(".py"):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if ctx.re.match(r"^\s*(from\s+unittest\s+import\s+mock|import\s+unittest\.mock|from\s+unittest\.mock\s+import)", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Do not use unittest.mock; inject deterministic fakes instead.",
                )

def no_unexplained_pragma_or_disable(ctx):
    """Coverage/linter/type exclusions must include a `- <reason>` explanation on the same line."""
    for path in ctx.scm.affected_files():
        if not (path.startswith("src/") or path.startswith("tests/")) or not path.endswith(".py"):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if "# pragma: no cover" in line and not ctx.re.match(r".*#\s*pragma:\s*no\s*cover\s*-\s*\S+", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "`# pragma: no cover` requires `- <reason>` on the same line.",
                )
            if "# type: ignore" in line and not ctx.re.match(r".*#\s*type:\s*ignore(\[[^\]]+\])?\s*-\s*\S+", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "`# type: ignore` requires `- <reason>` on the same line.",
                )
            if "# noqa" in line and not ctx.re.match(r".*#\s*noqa(:[A-Za-z0-9,\s]+)?\s*-\s*\S+", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "`# noqa` requires `- <reason>` on the same line.",
                )

def no_shell_true(ctx):
    """Forbid `shell=True` in subprocess execution under `src/`."""
    for path in ctx.scm.affected_files():
        if not path.startswith("src/") or not path.endswith(".py"):
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            if ctx.re.match(r".*\bshell\s*=\s*True\b.*", line):
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Never invoke subprocess with shell=True; pass explicit argument lists.",
                )

def no_heap_limit_bandaids(ctx):
    """Forbid `--max-old-space-size` memory-leak workarounds in scripts/manifests."""
    for path in ctx.scm.affected_files():
        if path.endswith(".star") or path.endswith(".md"):
            continue
        text = str(ctx.io.read_file(path))
        if "--max-old-space-size" in text:
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Do not inflate Node heap limits (--max-old-space-size); fix the underlying memory leak.",
            )

def no_hermes_md(ctx):
    """Forbid `HERMES.md` or `.hermes.md` from shadowing canonical `AGENTS.md`."""
    for path in ctx.scm.affected_files():
        name = path.rsplit("/", 1)[-1].lower()
        if name in ("hermes.md", ".hermes.md"):
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Use canonical AGENTS.md instead of HERMES.md/.hermes.md.",
            )

def no_internal_tracker_refs(ctx):
    """Forbid internal Linear (`INN-NNN`) or Beads (`makor-<id>`) tracker IDs in public repo files."""
    for path in ctx.scm.affected_files():
        if path in _POLICY_SOURCE_PATHS:
            continue
        lines = str(ctx.io.read_file(path)).splitlines()
        for idx, line in enumerate(lines, 1):
            m = ctx.re.match(r".*\b(INN-[0-9]+|makor-(?:[a-z]*[0-9][a-z0-9]{1,4}|[a-z]{3,4}\.[0-9]+)(?:\.[0-9]+)*)\b.*", line)
            if m:
                ctx.emit.finding(
                    level = "error",
                    filepath = path,
                    line = idx,
                    message = "Do not reference internal tracker ID '%s' in public repository files." % m.groups[1],
                )

def gate_integrity_invariants(ctx):
    """Block weakening of `shac.textproto` isolation, 100% coverage floor, or Trivy hard-fail."""
    st_shac = ctx.io.stat("shac.textproto")
    if st_shac and st_shac.is_file:
        shac_cfg = str(ctx.io.read_file("shac.textproto"))
        if ctx.re.match(r"(?m)^\s*allow_network\s*:\s*true\b", shac_cfg):
            ctx.emit.finding(
                level = "error",
                filepath = "shac.textproto",
                message = "shac.textproto must keep `allow_network: false` to preserve hermetic sandbox isolation.",
            )
    st_py = ctx.io.stat("pyproject.toml")
    if st_py and st_py.is_file:
        pyproj = str(ctx.io.read_file("pyproject.toml"))
        if not ctx.re.match(r"(?m)^\s*fail_under\s*=\s*100(\.0+)?\s*$", pyproj):
            ctx.emit.finding(
                level = "error",
                filepath = "pyproject.toml",
                message = "pyproject.toml must preserve `fail_under = 100` coverage floor.",
            )
    for wf in (".github/workflows/ci.yml", ".github/workflows/reusable-trivy.yml"):
        st_wf = ctx.io.stat(wf)
        if st_wf and st_wf.is_file:
            wf_text = str(ctx.io.read_file(wf))
            if "trivy-action" in wf_text and 'exit-code: "1"' not in wf_text and "exit-code: '1'" not in wf_text:
                ctx.emit.finding(
                    level = "error",
                    filepath = wf,
                    message = "Trivy security gate in %s must preserve `exit-code: \"1\"`." % wf,
                )

def automated_pr_blast_radius(ctx):
    """Block automated PRs from mutating protected governance, workflow, or policy files."""
    if ctx.vars.get("automated_pr") != "true":
        return
    for path in ctx.scm.affected_files():
        if (
            path in _PROTECTED_AUTOMATED_PR_EXACT_PATHS or
            path.startswith(".github/workflows/") or
            path.startswith("checks/")
        ):
            ctx.emit.finding(
                level = "error",
                filepath = path,
                message = "Automated PRs (automated_pr=true) must not modify protected workflow, governance, or policy file '%s'." % path,
            )

def register_org_policy_checks():
    for impl in [
        no_unpinned_github_actions,
        no_unpinned_workflow_flake_refs,
        no_secrets_in_workflow_if_conditionals,
        no_unsafe_renovate_runner_config,
        no_secrets_or_env_files,
        no_tracked_beads,
        no_unittest_mock_in_tests,
        no_unexplained_pragma_or_disable,
        no_shell_true,
        no_heap_limit_bandaids,
        no_hermes_md,
        no_internal_tracker_refs,
        gate_integrity_invariants,
        automated_pr_blast_radius,
    ]:
        shac.register_check(impl)
