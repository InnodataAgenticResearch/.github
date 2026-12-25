# Org-Level Automation Credentials Setup (Renovate & Two-Identity Auto-Merge)

Self-hosted OSS Renovate (`renovatebot/github-action` in `.github/workflows/renovate.yml`) runs directly inside GitHub Actions so it can execute Nix `flake.lock` updates and `shac-mcp` post-upgrade checks (which Mend's hosted SaaS Renovate app blocks for security).

Because GitHub blocks PRs opened with the built-in `secrets.GITHUB_TOKEN` from triggering `pull_request` CI workflows—and forbids an identity from approving its own PR against protected `main`—configure **org-level** credentials once on `InnodataAgenticResearch`.

---

## Option A (Recommended): Two Free Internal GitHub Apps

Create two GitHub Apps under **InnodataAgenticResearch -> Settings -> Developer settings -> GitHub Apps -> New GitHub App** (Webhook: unchecked / inactive):

### 1. Updater App (`innodata-oss-renovate-updater`)
- **Permissions (strictly minimal — never grant `Administration`):**
  - Repository `Contents`: Read & write
  - Repository `Pull requests`: Read & write
  - Repository `Workflows`: Read & write (required to bump 40-char Action SHAs)
  - Repository `Metadata`: Read-only
- Install the app **only on public repositories** (`.github`, `shac-mcp`, `zoekt-mcp`) so private organization repositories remain completely isolated from public runner tokens.
- Generate a private key (`.pem`) and note the **App ID**.

### 2. Reviewer App (`innodata-oss-policy-reviewer`) — Required before enabling `required_pull_request_reviews`
- **Permissions:**
  - Repository `Contents`: Read & write (required for enabling GitHub auto-merge)
  - Repository `Pull requests`: Read & write
  - Repository `Metadata`: Read-only
- Install on the same public repositories (`.github`, `shac-mcp`, `zoekt-mcp`), generate a private key (`.pem`), and note the **App ID**.

### 3. Store Once at the Organization Level

Refresh your `gh` CLI token with `admin:org` scope (one time) and set the org variables/secrets scoped strictly to the public repos:

```bash
gh auth refresh -h github.com -s admin:org

# Updater App (unblocks Central Public Repos Renovate Watcher & per-repo workflows)
gh variable set UPDATER_APP_ID --org InnodataAgenticResearch --visibility selected \
  --repos ".github,shac-mcp,zoekt-mcp" --body "<UPDATER_APP_ID>"
gh secret set UPDATER_APP_PRIVATE_KEY --org InnodataAgenticResearch --visibility selected \
  --repos ".github,shac-mcp,zoekt-mcp" < /path/to/updater-app.private-key.pem

# Reviewer App (enables two-identity shac-mcp approval + native squash auto-merge)
gh variable set REVIEWER_APP_ID --org InnodataAgenticResearch --visibility selected \
  --repos ".github,shac-mcp,zoekt-mcp" --body "<REVIEWER_APP_ID>"
gh secret set REVIEWER_APP_PRIVATE_KEY --org InnodataAgenticResearch --visibility selected \
  --repos ".github,shac-mcp,zoekt-mcp" < /path/to/reviewer-app.private-key.pem

# After verifying the App token works, delete repo-level PAT fallbacks:
for r in .github shac-mcp zoekt-mcp; do
  gh secret delete RENOVATE_TOKEN -R "InnodataAgenticResearch/${r}" || true
done
```

> **Branch-Protection Ordering Invariant:** Keep `enforce_admins: true` and strict `required_status_checks` enabled at all times, but only enable `required_pull_request_reviews` (`required_approving_review_count: 1`) *after* `UPDATER_APP_ID` and `REVIEWER_APP_ID` are both provisioned and verified—GitHub prohibits an identity from approving its own PR.

---

## Option B (Temporary Fallback Only): Repo-Scoped Fine-Grained PAT

> **Security Rule:** Never store a classic `repo`-scoped PAT in `RENOVATE_TOKEN` on a public repository (a classic PAT carries access to private org repositories). If using a temporary PAT before registering the GitHub Apps, mint a **Fine-Grained PAT** restricted exclusively to `.github`, `shac-mcp`, and `zoekt-mcp` with `Contents: RW`, `Pull requests: RW`, and `Workflows: RW` (no `Administration` scope):

```bash
gh auth refresh -h github.com -s admin:org

# Fine-grained PAT scoped strictly to public repos (no Administration, no private repos):
gh secret set RENOVATE_TOKEN --org InnodataAgenticResearch --visibility selected \
  --repos ".github,shac-mcp,zoekt-mcp"
```

---

## Verification

Trigger a dry run immediately after setting credentials:

```bash
gh workflow run renovate-public-watcher.yml -R InnodataAgenticResearch/.github -f dry_run=lookup
```
