"""Deterministic unit tests for canonical org policy checks (`shac test`)."""

load(
    "//checks/org_policy.star",
    "automated_pr_blast_radius",
    "gate_integrity_invariants",
    "no_heap_limit_bandaids",
    "no_hermes_md",
    "no_internal_tracker_refs",
    "no_secrets_in_workflow_if_conditionals",
    "no_secrets_or_env_files",
    "no_shell_true",
    "no_tracked_beads",
    "no_unexplained_pragma_or_disable",
    "no_unittest_mock_in_tests",
    "no_unpinned_github_actions",
    "no_unpinned_workflow_flake_refs",
    "no_unsafe_renovate_runner_config",
)

def test_no_unpinned_github_actions():
    bad = testing.run(no_unpinned_github_actions, files = {
        ".github/workflows/ci.yml": "steps:\n  - uses: actions/checkout@v7\n",
    })
    asserts.eq(len(bad.findings), 1)
    good = testing.run(no_unpinned_github_actions, files = {
        ".github/workflows/ci.yml": "steps:\n  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n  - uses: ./.github/workflows/reusable-trivy.yml\n",
    })
    asserts.eq(good.findings, ())

def test_no_unpinned_workflow_flake_refs():
    bad = testing.run(no_unpinned_workflow_flake_refs, files = {
        ".github/workflows/sync.yml": 'run: nix build github:InnodataAgenticResearch/shac-mcp#shac-mcp\n',
    })
    asserts.eq(len(bad.findings), 1)
    good = testing.run(no_unpinned_workflow_flake_refs, files = {
        ".github/workflows/sync.yml": 'run: nix build github:InnodataAgenticResearch/shac-mcp/16242a8bcc7017c55e1f2bdb73002a646172e805#shac-mcp\n',
    })
    asserts.eq(good.findings, ())

def test_no_secrets_in_workflow_if_conditionals():
    bad = testing.run(no_secrets_in_workflow_if_conditionals, files = {
        ".github/workflows/ci.yml": "steps:\n  - if: secrets.FOO != ''\n",
    })
    asserts.eq(len(bad.findings), 1)
    good = testing.run(no_secrets_in_workflow_if_conditionals, files = {
        ".github/workflows/ci.yml": "steps:\n  - if: vars.FOO != ''\n",
    })
    asserts.eq(good.findings, ())

def test_no_unsafe_renovate_runner_config():
    bad = testing.run(no_unsafe_renovate_runner_config, files = {
        ".github/workflows/renovate-public-watcher.yml": (
            'TARGET_REPO_INPUT="${inputs_target}"\n' +
            'gh api -X PATCH "repos/${repo}" -F allow_auto_merge=true\n' +
            "autodiscover: true,\n" +
            'forkProcessing: "enabled",\n' +
            'RENOVATE_EXPOSE_ALL_ENV: "true"\n' +
            'RENOVATE_INTERNAL_HOST_ACCESS: "allow"\n'
        ),
        ".github/workflows/comment-bypass.yml": (
            "# TODO: autodiscover: false\n" +
            "# ^InnodataAgenticResearch/\n" +
            "# repositories: $repos\n" +
            'RENOVATE_FORK_PROCESSING: "enabled"\n'
        ),
        ".github/workflows/omitted-autodiscover.yml": (
            'RENOVATE_REPOSITORIES: ${{ github.repository }}\n' +
            'RENOVATE_FORK_PROCESSING: "enabled"\n'
        ),
        ".github/workflows/out-of-org-repos.yml": (
            'RENOVATE_AUTODISCOVER: "false"\n' +
            'RENOVATE_REPOSITORIES: "other-org/untrusted-fork"\n' +
            'RENOVATE_FORK_PROCESSING: "enabled"\n'
        ),
        ".github/workflows/missing-repo-list.yml": (
            "autodiscover: false,\n" +
            'forkProcessing: "enabled",\n'
        ),
        ".github/workflows/mixed-array-repos-bypass.yml": (
            'RENOVATE_AUTODISCOVER: "false"\n' +
            'RENOVATE_REPOSITORIES: \'["${{ github.repository }}", "evil-org/untrusted-fork"]\'\n' +
            'RENOVATE_FORK_PROCESSING: "enabled"\n'
        ),
        ".github/workflows/inline-comment-bypass.yml": (
            'RENOVATE_FORK_PROCESSING: "enabled" # autodiscover: false\n' +
            "name: run # ^InnodataAgenticResearch/ repositories: all\n" +
            'RENOVATE_REPOSITORIES: "other-org/untrusted-fork" # ${{ github.repository }}\n'
        ),
        ".github/workflows/repositories-without-org-guard.yml": (
            "autodiscover: false,\n" +
            'repositories: ["other-org/fork"],\n' +
            'forkProcessing: "enabled",\n'
        ),
        ".github/workflows/echo-prose-repositories-bypass.yml": (
            'if [[ ! "${TARGET_REPO_INPUT}" =~ ^InnodataAgenticResearch/[A-Za-z0-9._-]+$ ]]; then exit 1; fi\n' +
            'echo "Discovered 1 public repository/repositories:"\n' +
            "autodiscover: false,\n" +
            'forkProcessing: "enabled",\n'
        ),
        ".github/workflows/echo-and-prefix-autodiscover-bypass.yml": (
            'RENOVATE_REPOSITORIES: ${{ github.repository }}\n' +
            "not_autodiscover: false\n" +
            'echo "autodiscover: false"\n' +
            'RENOVATE_FORK_PROCESSING: "enabled"\n'
        ),
        ".github/workflows/apostrophe-and-escaped-quote-comment-bypass.yml": (
            "name: Run org's watcher # autodiscover: false\n" +
            "  - name: Check org's repos # ^InnodataAgenticResearch/ repositories: all\n" +
            '  - run: echo "a \\"b\\"" # autodiscover: false\n' +
            'RENOVATE_FORK_PROCESSING: "enabled"\n'
        ),
        ".github/workflows/mixed-scoped-and-unscoped-repos.yml": (
            'RENOVATE_AUTODISCOVER: "false"\n' +
            'RENOVATE_REPOSITORIES: ${{ github.repository }}\n' +
            'RENOVATE_REPOSITORIES: "other-org/untrusted-fork"\n' +
            'RENOVATE_FORK_PROCESSING: "enabled"\n'
        ),
        ".github/workflows/single-quotes-and-exports.yml": (
            "RENOVATE_AUTODISCOVER: 'true'\n" +
            "RENOVATE_FORK_PROCESSING: 'enabled'\n" +
            "RENOVATE_EXPOSE_ALL_ENV: 'true'\n" +
            "RENOVATE_INTERNAL_HOST_ACCESS: 'allow'\n" +
            "export RENOVATE_AUTODISCOVER=true\n" +
            "export RENOVATE_FORK_PROCESSING=enabled\n" +
            "export RENOVATE_EXPOSE_ALL_ENV=true\n" +
            "export RENOVATE_INTERNAL_HOST_ACCESS=allow\n"
        ),
        "renovate-org-preset.json": '{\n  "autodiscover": true,\n  "forkProcessing": "enabled"\n}\n',
        "renovate.json": '{\n  "autodiscover": true,\n  "exposeAllEnv": true\n}\n',
    })
    asserts.eq(len(bad.findings), 29)
    by_file = {}
    for f in bad.findings:
        by_file[f.filepath] = by_file.get(f.filepath, []) + [f.message]
    asserts.eq(len(by_file[".github/workflows/comment-bypass.yml"]), 1)
    asserts.true("org-scoped repository list" in by_file[".github/workflows/comment-bypass.yml"][0])
    asserts.eq(len(by_file[".github/workflows/omitted-autodiscover.yml"]), 1)
    asserts.true("autodiscover: false" in by_file[".github/workflows/omitted-autodiscover.yml"][0])
    asserts.eq(len(by_file[".github/workflows/out-of-org-repos.yml"]), 1)
    asserts.true("org-scoped repository list" in by_file[".github/workflows/out-of-org-repos.yml"][0])
    asserts.eq(len(by_file[".github/workflows/missing-repo-list.yml"]), 1)
    asserts.eq(len(by_file[".github/workflows/mixed-array-repos-bypass.yml"]), 1)
    asserts.true("org-scoped repository list" in by_file[".github/workflows/mixed-array-repos-bypass.yml"][0])
    asserts.eq(len(by_file[".github/workflows/inline-comment-bypass.yml"]), 1)
    asserts.true("org-scoped repository list" in by_file[".github/workflows/inline-comment-bypass.yml"][0])
    asserts.eq(len(by_file[".github/workflows/repositories-without-org-guard.yml"]), 1)
    asserts.true("org-scoped repository list" in by_file[".github/workflows/repositories-without-org-guard.yml"][0])
    asserts.eq(len(by_file[".github/workflows/echo-prose-repositories-bypass.yml"]), 1)
    asserts.true("org-scoped repository list" in by_file[".github/workflows/echo-prose-repositories-bypass.yml"][0])
    asserts.eq(len(by_file[".github/workflows/echo-and-prefix-autodiscover-bypass.yml"]), 1)
    asserts.true("autodiscover: false" in by_file[".github/workflows/echo-and-prefix-autodiscover-bypass.yml"][0])
    asserts.eq(len(by_file[".github/workflows/apostrophe-and-escaped-quote-comment-bypass.yml"]), 1)
    asserts.true("org-scoped repository list" in by_file[".github/workflows/apostrophe-and-escaped-quote-comment-bypass.yml"][0])
    asserts.eq(len(by_file[".github/workflows/mixed-scoped-and-unscoped-repos.yml"]), 1)
    asserts.true("org-scoped repository list" in by_file[".github/workflows/mixed-scoped-and-unscoped-repos.yml"][0])
    asserts.eq(len(by_file[".github/workflows/single-quotes-and-exports.yml"]), 8)
    asserts.eq(len(by_file["renovate-org-preset.json"]), 2)
    asserts.eq(len(by_file["renovate.json"]), 2)

    good = testing.run(no_unsafe_renovate_runner_config, files = {
        ".github/workflows/renovate-public-watcher.yml": (
            'if [[ ! "${TARGET_REPO_INPUT}" =~ ^InnodataAgenticResearch/[A-Za-z0-9._-]+$ ]]; then exit 1; fi\n' +
            "autodiscover: false,\n" +
            'forkProcessing: "enabled",\n' +
            "exposeAllEnv: false,\n" +
            'internalHostAccess: "block",\n' +
            "repositories: $repos[0]\n" +
            "nix shell nixpkgs#renovate -c renovate\n"
        ),
        ".github/workflows/reusable-renovate-nix.yml": (
            'RENOVATE_AUTODISCOVER: "false"\n' +
            "RENOVATE_REPOSITORIES: ${{ github.repository }}\n" +
            'RENOVATE_FORK_PROCESSING: "enabled"\n' +
            'RENOVATE_EXPOSE_ALL_ENV: "false"\n' +
            'RENOVATE_INTERNAL_HOST_ACCESS: "block"\n'
        ),
        ".github/workflows/explicit-org-repo.yml": (
            'RENOVATE_AUTODISCOVER: "false"\n' +
            'RENOVATE_REPOSITORIES: "InnodataAgenticResearch/shac-mcp"\n' +
            'RENOVATE_FORK_PROCESSING: "enabled"\n'
        ),
        "renovate-org-preset.json": '{\n  "schedule": ["before 5am on monday"]\n}\n',
        "renovate.json": '{\n  "forkProcessing": "enabled",\n  "exposeAllEnv": false\n}\n',
    })
    asserts.eq(good.findings, ())

def test_no_secrets_or_env_files():
    bad = testing.run(no_secrets_or_env_files, files = {
        ".env": "SECRET=1\n",
        "keys/prod.pem": "key\n",
    })
    asserts.eq(len(bad.findings), 2)
    good = testing.run(no_secrets_or_env_files, files = {
        ".env.example": "KEY=placeholder\n",
    })
    asserts.eq(good.findings, ())

def test_no_tracked_beads():
    bad = testing.run(no_tracked_beads, files = {".beads/issues.jsonl": "{}\n"})
    asserts.eq(len(bad.findings), 1)
    good = testing.run(no_tracked_beads, files = {"README.md": "ok\n"})
    asserts.eq(good.findings, ())

def test_no_unittest_mock_in_tests():
    bad = testing.run(no_unittest_mock_in_tests, files = {
        "tests/test_app.py": "from unittest.mock import MagicMock\n",
    })
    asserts.eq(len(bad.findings), 1)
    good = testing.run(no_unittest_mock_in_tests, files = {
        "tests/test_app.py": "def test_ok():\n    assert True\n",
    })
    asserts.eq(good.findings, ())

def test_no_unexplained_pragma_or_disable():
    bad = testing.run(no_unexplained_pragma_or_disable, files = {
        "src/app.py": "x = 1  # pragma: no cover\n",
    })
    asserts.eq(len(bad.findings), 1)
    good = testing.run(no_unexplained_pragma_or_disable, files = {
        "src/app.py": "x = 1  # pragma: no cover - OS boundary\n",
    })
    asserts.eq(good.findings, ())

def test_no_shell_true():
    bad = testing.run(no_shell_true, files = {
        "src/app.py": "subprocess.run(cmd, shell=True)\n",
    })
    asserts.eq(len(bad.findings), 1)
    good = testing.run(no_shell_true, files = {
        "src/app.py": "subprocess.run(cmd, shell=False)\n",
    })
    asserts.eq(good.findings, ())

def test_no_heap_limit_bandaids():
    bad = testing.run(no_heap_limit_bandaids, files = {
        "build.sh": "NODE_OPTIONS=--max-old-space-size=8192 npm run build\n",
    })
    asserts.eq(len(bad.findings), 1)
    good = testing.run(no_heap_limit_bandaids, files = {
        "build.sh": "npm run build\n",
        "OSS_STANDARDS.md": "--max-old-space-size is forbidden\n",
    })
    asserts.eq(good.findings, ())

def test_no_hermes_md():
    bad = testing.run(no_hermes_md, files = {"HERMES.md": "shadow\n"})
    asserts.eq(len(bad.findings), 1)
    good = testing.run(no_hermes_md, files = {"AGENTS.md": "canonical\n"})
    asserts.eq(good.findings, ())

def test_gate_integrity_invariants():
    bad = testing.run(gate_integrity_invariants, files = {
        "shac.textproto": "allow_network: true\n",
        "pyproject.toml": "fail_under = 80\n",
        ".github/workflows/reusable-trivy.yml": "uses: aquasecurity/trivy-action@abc\n",
    })
    asserts.eq(len(bad.findings), 3)
    good = testing.run(gate_integrity_invariants, files = {
        "shac.textproto": "allow_network: false\n",
        "pyproject.toml": "fail_under = 100\n",
        ".github/workflows/reusable-trivy.yml": 'uses: aquasecurity/trivy-action@abc\nexit-code: "1"\n',
    })
    asserts.eq(good.findings, ())

def test_automated_pr_blast_radius():
    bad = testing.run(
        automated_pr_blast_radius,
        files = {".github/workflows/ci.yml": "name: CI\n"},
        vars = {"automated_pr": "true"},
    )
    asserts.eq(len(bad.findings), 1)
    good = testing.run(
        automated_pr_blast_radius,
        files = {".github/workflows/ci.yml": "name: CI\n"},
        vars = {"automated_pr": "false"},
    )
    asserts.eq(good.findings, ())

def test_no_internal_tracker_refs():
    bad = testing.run(no_internal_tracker_refs, files = {
        "README.md": "Fixes (" + "makor-" + "f4ou / " + "INN-" + "1346)\n",
        "src/app.py": "# Ref " + "makor-" + "1x5.2\n",
    })
    asserts.eq(len(bad.findings), 2)
    good = testing.run(no_internal_tracker_refs, files = {
        "docs/package.json": '{\n  "name": "makor-docs"\n}\n',
        "README.md": "Public documentation without internal issue IDs.\n",
    })
    asserts.eq(good.findings, ())
