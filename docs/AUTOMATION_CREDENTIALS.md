# Org-Level Automation Credentials Setup (Renovate & Two-Identity Auto-Merge)

Self-hosted OSS Renovate (`renovatebot/github-action` in `.github/workflows/renovate.yml`) runs directly inside GitHub Actions so it can execute Nix `flake.lock` updates and `shac-mcp` post-upgrade checks (which Mend's hosted SaaS Renovate app blocks for security).

Because GitHub blocks PRs opened with the built-in `secrets.GITHUB_TOKEN` from triggering `pull_request` CI workflows—and forbids an identity from approving its own PR against protected `main`—configure **org-level** credentials once on `InnodataAgenticResearch`.

---

## Option A (Recommended): Two Free Internal GitHub Apps

Create two GitHub Apps under **InnodataAgenticResearch -> Settings -> Developer settings -> GitHub Apps -> New GitHub App** (Webhook: unchecked / inactive):

### 1. Updater App (`innodata-oss-renovate-updater`)
- **Permissions:**
  - Repository `Contents`: Read & write
  - Repository `Pull requests`: Read & write
  - Repository `Workflows`: Read & write (required to bump 40-char Action SHAs)
  - Repository `Metadata`: Read-only
- Install the app on your public repositories (or all org repositories).
- Generate a private key (`.pem`) and note the **App ID**.

### 2. Reviewer App (`innodata-oss-policy-reviewer`) — Optional, only for auto-merge
- **Permissions:**
  - Repository `Contents`: Read & write (required for enabling GitHub auto-merge)
  - Repository `Pull requests`: Read & write
  - Repository `Metadata`: Read-only
- Install on the same repositories, generate a private key (`.pem`), and note the **App ID**.

### 3. Store Once at the Organization Level

Refresh your `gh` CLI token with `admin:org` scope (one time) and set the org variables/secrets scoped to public repos (or selected repos):

```bash
gh auth refresh -h github.com -s admin:org

# Updater App (unblocks Nightly Renovate across all public repos)
gh variable set UPDATER_APP_ID --org InnodataAgenticResearch --visibility selected \
  --repos "shac-mcp,zoekt-mcp" --body "<UPDATER_APP_ID>"
gh secret set UPDATER_APP_PRIVATE_KEY --org InnodataAgenticResearch --visibility selected \
  --repos "shac-mcp,zoekt-mcp" < /path/to/updater-app.private-key.pem

# Reviewer App (enables two-identity shac-mcp approval + native squash auto-merge)
gh variable set REVIEWER_APP_ID --org InnodataAgenticResearch --visibility selected \
  --repos "shac-mcp,zoekt-mcp" --body "<REVIEWER_APP_ID>"
gh secret set REVIEWER_APP_PRIVATE_KEY --org InnodataAgenticResearch --visibility selected \
  --repos "shac-mcp,zoekt-mcp" < /path/to/reviewer-app.private-key.pem
```

---

## Option B (Fastest): Fine-Grained PAT Fallback

If you want `Nightly Renovate` green immediately (with manual PR approval instead of two-identity auto-merge):

```bash
gh auth refresh -h github.com -s admin:org

# Fine-grained PAT with Contents (RW), Pull requests (RW), Workflows (RW) on public repos:
gh secret set RENOVATE_TOKEN --org InnodataAgenticResearch --visibility selected \
  --repos "shac-mcp,zoekt-mcp"
```

---

## Verification

Trigger a dry run immediately after setting credentials:

```bash
gh workflow run renovate.yml -R InnodataAgenticResearch/shac-mcp -f dry_run=lookup
gh workflow run renovate.yml -R InnodataAgenticResearch/zoekt-mcp -f dry_run=lookup
```
