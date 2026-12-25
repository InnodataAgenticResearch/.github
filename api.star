"""Public `shac` package entrypoint (`load("@org-policy//api.star", ...)`)."""

load(
    "//checks/org_policy.star",
    _automated_pr_blast_radius = "automated_pr_blast_radius",
    _gate_integrity_invariants = "gate_integrity_invariants",
    _no_heap_limit_bandaids = "no_heap_limit_bandaids",
    _no_hermes_md = "no_hermes_md",
    _no_internal_tracker_refs = "no_internal_tracker_refs",
    _no_secrets_in_workflow_if_conditionals = "no_secrets_in_workflow_if_conditionals",
    _no_secrets_or_env_files = "no_secrets_or_env_files",
    _no_shell_true = "no_shell_true",
    _no_tracked_beads = "no_tracked_beads",
    _no_unexplained_pragma_or_disable = "no_unexplained_pragma_or_disable",
    _no_unittest_mock_in_tests = "no_unittest_mock_in_tests",
    _no_unpinned_github_actions = "no_unpinned_github_actions",
    _no_unpinned_workflow_flake_refs = "no_unpinned_workflow_flake_refs",
    _no_unsafe_renovate_runner_config = "no_unsafe_renovate_runner_config",
    _register_org_policy_checks = "register_org_policy_checks",
)

automated_pr_blast_radius = _automated_pr_blast_radius
gate_integrity_invariants = _gate_integrity_invariants
no_heap_limit_bandaids = _no_heap_limit_bandaids
no_hermes_md = _no_hermes_md
no_internal_tracker_refs = _no_internal_tracker_refs
no_secrets_in_workflow_if_conditionals = _no_secrets_in_workflow_if_conditionals
no_secrets_or_env_files = _no_secrets_or_env_files
no_shell_true = _no_shell_true
no_tracked_beads = _no_tracked_beads
no_unexplained_pragma_or_disable = _no_unexplained_pragma_or_disable
no_unittest_mock_in_tests = _no_unittest_mock_in_tests
no_unpinned_github_actions = _no_unpinned_github_actions
no_unpinned_workflow_flake_refs = _no_unpinned_workflow_flake_refs
no_unsafe_renovate_runner_config = _no_unsafe_renovate_runner_config
register_org_policy_checks = _register_org_policy_checks
