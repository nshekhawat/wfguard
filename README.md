# wfguard

**A security scanner for GitHub Actions that reports exploitable risks, not just style issues, and fixes them safely.**

wfguard reads your workflows and composite actions the way an attacker does. It works out who can trigger each job, what that job can reach, and whether attacker-controlled data can get there. Every finding includes the exact line, why it is exploitable, and a concrete fix. `wfguard fix` can apply many of those fixes for you, and it re-scans each edit to confirm the fix works.

Analysis is deterministic by default: no model provider is contacted and no source leaves your machine. An optional LLM pass (`--llm`) can be added for cross-file review.

```text
 CRITICAL   untrusted-checkout
    .github/workflows/pr-preview.yml:18:15  job build › step 2 (Checkout PR)
    pull_request_target checks out the PR head and then runs `npm ci`; the fork's code
    executes with secrets.NPM_TOKEN and a write token in reach.
    → Use `pull_request` for the build, and hand artifacts to a separate privileged
      workflow_run job that never executes them.
```

## Why

Attacks on CI/CD supply chains now happen every week. Compromised actions, poisoned caches, pwn requests and hijacked AI agents have leaked secrets and published malicious releases at well-known projects. wfguard's rules come from those incidents. They aim for few false positives and high signal:

- **Context-aware severity.** A risky pattern is critical under `pull_request_target`, `workflow_run` or `issue_comment`. The same pattern is lower under fork-only `pull_request` events, and lower again behind a real gate such as a same-repo check, `author_association`, or an environment with required reviewers.
- **Cross-file taint.** Untrusted input is followed through reusable workflows (`workflow_call`) and local composite actions, including the `$/` same-repository syntax.
- **Online verification (optional).** wfguard checks GitHub Security Advisories for the `actions` ecosystem and flags impostor commits (SHA pins that point into a fork network) and archived or moved action repositories. The API calls are batched and memoised.
- **Built for teams.** It has policy files, inline suppressions that require a reason, baselines, SARIF for code scanning, organisation-wide scans, an Actions inventory, and checks of repository and organisation settings.

## Install

```sh
# Go 1.27.4+
go install github.com/nshekhawat/wfguard/v2/cmd/wfguard@latest

# or download a release binary (Linux, macOS, Windows; amd64/arm64)
gh release download --repo nshekhawat/wfguard --pattern "wfguard_*_$(uname -s | tr A-Z a-z)_amd64.tar.gz"
```

Release archives come with `checksums.txt` and GitHub build provenance. To verify an archive:

```sh
gh attestation verify wfguard_<version>_linux_amd64.tar.gz --repo nshekhawat/wfguard
```

## Quick start

```sh
wfguard scan .                          # scan a local checkout
wfguard scan octo/repo                  # scan a remote repository over the API
wfguard scan . --min-severity medium    # show more (the default threshold is high)
wfguard fix .                           # preview verified fixes as a diff
wfguard fix . --write                   # apply them
wfguard rules expression-injection      # rule documentation
```

Exit codes: `0` means no findings at or above `--fail-on`; `1` means there were findings; `2` means wfguard hit an error, including a workflow file it could not parse (pass `--fail-on none` to tolerate that). If a GitHub API check fails, the report carries a warning instead of looking clean.

## In CI

### GitHub Action

```yaml
name: wfguard
on:
  pull_request:
  push:
    branches: [main]

permissions: {}

jobs:
  wfguard:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # only needed to upload SARIF
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - uses: nshekhawat/wfguard@7094772f530073e3e9e139ea390300c59c3d27c4 # v2.1.2
        with:
          sarif: wfguard.sarif
      - if: ${{ !cancelled() && github.event_name == 'push' }}
        uses: github/codeql-action/upload-sarif@915412ff23e8b7659517e607487dbeae018f2934 # v4.39.5
        with:
          sarif_file: wfguard.sarif
          category: wfguard
```

The action downloads the release binary, checks its checksum and that its build provenance was signed by this repository's release workflow for that tag, and runs the scan. The version it installs is fixed in `action.yml`, so pinning the action to a commit SHA also pins the binary. Findings are emitted as annotations on the pull request diff. Inputs: `path`, `version`, `min-severity`, `fail-on`, `sarif`, `args` and `token`.

With Dependabot enabled for `github-actions`, it updates these SHAs and their version comments together.

### Code scanning alerts

GitHub code scanning only knows about findings that appear in the SARIF file, and it does not read SARIF's `suppressions` property. wfguard therefore leaves suppressed findings out of SARIF. When you ignore a finding in `.wfguard.yml` or with an inline comment, the next upload from the same branch and category no longer contains it, and GitHub closes the alert. That is the same thing that happens when you fix it. Pass `--sarif-include-suppressed` only for SARIF consumers that do honour suppressions.

To handle an alert:

1. **Fix it.** Most alerts include a `Fix:` line, and `wfguard fix` can apply many fixes for you. For example, `missing-lockfile` is fixed by committing a workflow lockfile:
   ```sh
   gh extension install github/gh-actions-lock
   gh actions-lock                 # writes .github/workflows/actions.lock; review the diff
   gh actions-lock --verify        # add this to CI to keep the lockfile in sync
   ```
   gh actions-lock replaces SHA pins in the workflows with exact version tags and moves the commits into the lockfile. wfguard treats those locked tags as pinned. This repository's own CI runs `gh actions-lock --verify` as an example.
2. **Accept it in policy.** Add an `ignore` entry with a reason and an `until` date to `.wfguard.yml` (see [Policy and suppressions](#policy-and-suppressions)). The decision is then reviewed in a pull request, it expires on schedule, and the alert closes on the next scan.
3. **Dismiss it in GitHub.** Use "won't fix" or "false positive" on the alert page. This decision lives only in GitHub, so local and CLI runs keep reporting the finding.

### pre-commit

```yaml
repos:
  - repo: https://github.com/nshekhawat/wfguard
    rev: v2.1.2
    hooks:
      - id: wfguard
```

The hook runs offline and is triggered only when workflow or `action.yml` files change.

## What it detects

The current release has 27 rules. See [docs/rules.md](docs/rules.md) for the full reference, with examples, remediation, CWE and OpenSSF Scorecard mappings.

| Category | Rules |
|---|---|
| Injection | `expression-injection`, `github-env-injection`, `input-injection`, `insecure-commands` |
| Untrusted code | `untrusted-checkout`, `artifact-poisoning`, `cache-poisoning`, `bot-conditions`, `unsound-condition` |
| Credentials | `excessive-permissions`, `secrets-inherit`, `overprovisioned-secrets`, `secrets-exposure`, `unprotected-publish`, `long-lived-publish-token`, `artipacked` |
| Supply chain | `unpinned-action`, `compromised-action`, `known-vulnerable-action`¹, `impostor-commit`¹, `archived-action`¹, `unpinned-image`, `remote-script-execution`, `missing-lockfile` |
| Runners | `self-hosted-runner` |
| AI agents | `ai-agent-untrusted-input` |
| Malicious code | `suspicious-exfiltration` |

¹ These are online rules and need GitHub API access.

**Workflow lockfiles.** If the repository has a `.github/workflows/actions.lock` (written by `gh actions-lock`), wfguard reads it. A step action that the lockfile locks for that workflow counts as pinned, even when the workflow refers to it by tag, because the lockfile records the commit and the repository ID. A reference the lockfile does not cover is reported with advice to run `gh actions-lock`. Reusable workflows (`jobs.<id>.uses`) are not covered by the caller's lockfile, so they are still judged by their `uses:` ref.

`compromised-action` uses a curated list of real incidents that ships inside the binary (for example tj-actions/changed-files, reviewdog, trivy-action and kics-github-action). You can extend it with your own threat intelligence using `--compromised-db`.

## Fixing

`wfguard fix` makes minimal edits that keep the existing formatting:

| Finding | Fix |
|---|---|
| `unpinned-action`, `secrets-exposure` | Pin to the commit SHA and keep the version as a comment: `@<sha> # v4.2.1` (needs API access). In a repository with a workflow lockfile, step actions are left for `gh actions-lock` instead |
| `artipacked` | Add `persist-credentials: false` to `actions/checkout` |
| `expression-injection`, `input-injection` | Move each `${{ … }}` into `env:` and reference it as `"${VAR}"` in bash/sh, `process.env.VAR` in github-script, or `${env:VAR}` in PowerShell |

After editing, wfguard re-parses and re-scans every changed file. It discards the edits to a file if the result is invalid YAML, if a finding it claimed to fix is still reported, or if a new finding of medium severity or above appears. Without `--write` it prints a unified diff.

The fixer skips anything it cannot rewrite safely and tells you why. Examples: a step whose shell it cannot determine (a matrix `runs-on`, or `shell: python`), an expression inside single quotes, a heredoc or a longer JavaScript string, and a checkout followed by a step that pushes or fetches with git.

## Policy and suppressions

`wfguard init` writes a starter `.wfguard.yml`:

```yaml
min-severity: high
min-confidence: medium
fail-on: high
trusted-orgs: [my-org]          # your own actions count as first-party
rules:
  self-hosted-runner:
    labels: [linux-xl]          # extra labels that mean self-hosted
  unpinned-action:
    severity: high
ignore:
  - rule: secrets-inherit
    paths: [".github/workflows/release.yml"]
    reason: "callee is our reviewed reusable workflow"
    until: 2027-06-30           # the exception expires on this date
```

To suppress one finding inline, add a comment on the line or the line above it. A reason is required:

```yaml
- run: echo "${{ github.event.issue.title }}"  # wfguard: ignore[expression-injection] output is only logged
```

Inline ignores must name the rules; `ignore[*]` is rejected. wfguard warns about inline ignores that have no reason, use `*`, or never match a finding. Suppressed findings are listed in the JSON report but left out of SARIF; see [Code scanning alerts](#code-scanning-alerts).

**Baselines** let you adopt wfguard on an existing codebase without fixing everything on day one:

```sh
wfguard scan . --write-baseline .wfguard-baseline.json   # accept today's findings
wfguard scan . --baseline .wfguard-baseline.json         # fail only on new ones
```

Fingerprints do not include line numbers or step positions, so moving code or inserting steps does not invalidate the baseline. Renaming a step or its job does.

## Organisation scans and posture

```sh
export GITHUB_TOKEN=...   # or WFGUARD_GITHUB_TOKEN / GH_TOKEN
wfguard scan --org my-org --format html,json -o my-org
wfguard scan --org my-org --posture --repo-filter '^svc-' --concurrency 8
```

- **Inventory.** Every action, reusable workflow and container image in use, with whether it is pinned, plus the secrets, runner labels and triggers in use across the organisation.
- **Posture (`--posture`).** Organisation and repository settings that matter for Actions security:
  - allowed actions
  - SHA-pinning enforcement
  - whether the default `GITHUB_TOKEN` is read-only
  - whether Actions may approve pull requests
  - approval for fork PRs
  - default-branch protection
  - CODEOWNERS
  - workflow lockfile

  These checks need a token with read access to administration settings. Any setting that cannot be read is reported as `unknown`, not as a failure.
- **GitHub Enterprise Server.** Use `--github-api-url https://ghe.example.com/api/v3/`.

Remote and organisation scans use only the policy passed with `--config`; without it they apply no policy, not even a `.wfguard.yml` in your working directory. A scanned repository's own `.wfguard.yml` and its inline `# wfguard: ignore` comments are not honoured, because the repository could otherwise suppress its own findings.

## Reports

`--format` takes one or more of the formats below, comma-separated. When you give several, `-o` is the base filename.

| Format | Use |
|---|---|
| `terminal` | Readable colour output (the default on a TTY) |
| `markdown` | PR comments and job summaries |
| `json` | Stable `wfguard/report/v1` schema for pipelines and dashboards |
| `sarif` | GitHub code scanning and other SARIF consumers. Suppressed findings are omitted unless you pass `--sarif-include-suppressed` |
| `html` | A single self-contained file with filters, inventory and posture |
| `github` | Workflow-command annotations for pull request diffs |

`terminal` and `github` always print to stdout, so `--format github,sarif -o wfguard.sarif` annotates the PR and writes the SARIF file to exactly that path.

## Optional LLM pass

```sh
export WFGUARD_LLM_BACKEND=openai            # any OpenAI-compatible API, or "gemini"
export WFGUARD_LLM_MODEL=<model id>
export WFGUARD_LLM_BASE_URL=https://api.openai.com/v1
export WFGUARD_LLM_API_KEY=...
wfguard llm-check                            # confirm the backend is reachable
wfguard scan . --llm                         # add model-reviewed findings (source: llm)
wfguard fix . --llm                          # model fixes for what the deterministic fixer can't handle
```

The LLM is never used unless you pass `--llm`. It receives the deterministic findings so it does not repeat them, and it can only report through a structured tool call. A model-proposed fix is accepted only if it passes the same verification as the deterministic fixer and removes at least one finding. This works with self-hosted models through vLLM, Ollama or LM Studio.

## Configuration reference

| Variable | Purpose |
|---|---|
| `WFGUARD_GITHUB_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN` | GitHub API token, checked in this order. When a token is set, online checks are on; use `--offline` to turn them off |
| `WFGUARD_TRUSTED_ORGS` | Comma-separated trusted publisher orgs |
| `WFGUARD_LOG_LEVEL` | `debug`, `info`, `warn` or `error` |
| `WFGUARD_LLM_BACKEND`, `_MODEL`, `_BASE_URL`, `_API_KEY` | Optional LLM settings |

To keep settings in a file, pass `--env-file <path>` (or set `WFGUARD_ENV_FILE`). wfguard never loads a `.env` on its own, so a repository you scan cannot inject endpoint URLs or trust settings. See [.env.example](.env.example).

## Development

```sh
make build test lint    # build, run the race-enabled tests, gofmt and vet
make docs               # regenerate docs/rules.md from rule metadata
make scan-self          # scan this repository with the current build
```

[DESIGN.md](DESIGN.md) describes the architecture and how to add a rule.

## License

Apache-2.0. See [LICENSE](LICENSE).
