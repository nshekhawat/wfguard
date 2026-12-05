# wfguard design

This document covers the architecture of wfguard v2: what it is for, how a scan flows through the code, the threat model behind the rules, and the plan for future work. The user-facing manual is [README.md](README.md). The rule reference, [docs/rules.md](docs/rules.md), is generated from rule metadata.

## 1. Goals

1. **Report exploitable risks.** Each finding should answer three questions: who can trigger the workflow, what attacker-controlled data reaches what sink, and what the attacker gains. Severity follows those answers, not the pattern alone.
2. **Deterministic by default.** Results must be reproducible, fast, and work offline. Workflow source never leaves the machine unless the user passes `--llm`.
3. **Fixes that are verified.** Every automatic edit is re-parsed and re-scanned before it is offered.
4. **Usable across an organisation.** wfguard needs policy files, reasoned suppressions, baselines, stable fingerprints, SARIF, organisation-wide scans, and checks of organisation and repository settings.
5. **Scope is GitHub Actions only.** wfguard covers workflows, composite and Docker actions, and reusable workflows. It does not cover other CI systems.

Non-goals: a hosted service, a runtime agent on runners, or scanning application dependencies. wfguard sits alongside existing SCA tooling rather than replacing it.

## 2. Threat model

| Attacker | Entry point | Typical goal |
|---|---|---|
| Anyone with a GitHub account | Fork PRs, issues, comments, discussions, branch and tag names, commit messages | Secrets, a write `GITHUB_TOKEN`, cache or artifact poisoning, code running on self-hosted runners |
| Compromised upstream action or maintainer | A moved tag or branch, a malicious release, an impostor commit in a fork network | Stealing secrets from every consumer (as in the tj-actions/changed-files and reviewdog incidents) |
| Insider or compromised contributor | Direct pushes, `workflow_dispatch` | Publishing a malicious release without review |
| Prompt injection | Issue or PR text read by an AI coding agent | Making the agent misuse its token or secrets |

**Trigger classes** drive severity (`internal/rules/helpers.go`):

- *Privileged and untrusted:* `pull_request_target`, `workflow_run`, `issue_comment`, `issues`, `discussion`, `discussion_comment`. These run in the base repository's context, with secrets and a write token, but untrusted people can trigger them. Default severity is **critical**.
- *Unprivileged:* `pull_request` and related events. Fork runs get a read-only token and no secrets, but same-repository branches and self-hosted runners still matter. Default severity is **high**, or **medium** if the workflow only runs for forks.
- *Composite actions* inherit their caller's context. Default severity is **high**.

**Gates** lower severity by one level. wfguard recognises these gates on the job's or step's `if:`: same-repository checks (`head.repo.full_name == github.repository` and its variants), `author_association`, actor allow-lists, an earlier step that checks permissions, and `environment:` (required reviewers). A label gate is also recognised, but the finding is marked as TOCTOU-prone, because a labelled PR can be updated after review.

## 3. Architecture

```
            local dir ─┐                         ┌─ GitHub API (optional)
  owner/repo, --org ───┤                         │   advisories, refs, tags,
   (git trees + blobs) │                         │   repos, settings
                       ▼                         ▼
 ┌──────────┐  fs.FS  ┌────────┐  Repo   ┌─────────────┐ findings ┌──────────────┐
 │  online  │ ──────▶ │ ingest │ ──────▶ │ engine +    │ ───────▶ │ config:      │
 │ (remote) │         │ +parse │         │ 27 rules    │          │ suppress,    │
 └──────────┘         └────────┘         └─────────────┘          │ baseline     │
                                                │                  └──────┬───────┘
                                                ▼                         ▼
                                        ┌──────────────┐          ┌──────────────┐
                                        │ fix (verify  │          │ report: term │
                                        │ by re-scan)  │          │ md json sarif│
                                        └──────────────┘          │ html github  │
                     inventory, posture ─────────────────────────▶└──────────────┘
```

| Package | Responsibility |
|---|---|
| `internal/workflow` | Data model. Parses YAML into `Workflow`/`Job`/`Step` with line and column positions; handles anchors, merge keys, block scalars, and `on:` parsed as the boolean `true`. Also expression extraction and normalisation, and the trigger lists. |
| `internal/ingest` | Discovers `.github/workflows/*.y?ml` and every `action.y?ml` in an `fs.FS`, records notable files (lockfile, CODEOWNERS, Dependabot), and parses the workflow lockfile. |
| `internal/rules` | The rule interface, shared helpers (trust, gates, checkout and publish detection), and the 27 rules. |
| `internal/engine` | Runs the rule set, applies severity overrides from config, sets the repository and fingerprint, deduplicates, and applies suppressions and baselines. |
| `internal/config` | `.wfguard.yml` (strict decoding: unknown keys are errors), inline ignores, baselines. |
| `internal/advisory` | The embedded list of compromised actions, plus version-range matching shared with GHSA data. |
| `internal/online` | A memoising GitHub REST client with batched advisory lookups, impostor-commit checks, ref resolution, remote fetch and organisation listing. Supports GHES. |
| `internal/fix` | Line-based editor that preserves formatting, plus the fix strategies and verification. |
| `internal/inventory`, `internal/posture` | The Actions inventory and the organisation and repository settings checks. |
| `internal/report` | Terminal, Markdown, JSON (`wfguard/report/v1`), SARIF 2.1.0, HTML, and GitHub annotations. |
| `internal/llm` | Optional: backend-neutral `Generator` (OpenAI-compatible or Gemini), a tool-using audit agent, and the LLM fixer. |
| `cmd/wfguard` | Cobra CLI: `scan`, `fix`, `rules`, `init`, `llm-check`, `version`. |

### 3.1 Parsing

wfguard walks the `yaml.v3` node tree directly instead of unmarshalling into structs. This keeps an exact position for every key and value, so findings point at the offending token, `PosIn` can locate a byte offset inside a block scalar, and the fixer can edit single lines. It also preserves trailing comments, which hold version hints (`# v4.2.1`) and inline ignores, and lets the parser accept everything GitHub accepts: `env: ${{ fromJSON(...) }}`, anchors, `<<` merge keys, and a string, list or map under `on:`.

### 3.2 Taint and the call graph

- Untrusted contexts are matched against a normalised expression (lower-case, with `['x']` rewritten to `.x`) using a curated list. Examples: `github.event.pull_request.title`, `github.head_ref`, `github.event.*.body`, `github.event.commits.*.message`, and `github.event.workflow_run.head_branch`.
- `expression-injection` follows `env:` indirection: an untrusted value bound at the workflow, job or step level and then referenced in `run:` as `$VAR` or `${VAR}`.
- `input-injection` builds a call graph of `uses:` edges, from jobs to reusable workflows and from steps to local composite actions (`./` or `$/`). An input is tainted if any caller passes an untrusted expression to it, directly or through its own inputs (memoised, depth ≤ 6). The finding is reported at the sink, with the caller chain as evidence.

### 3.3 Findings and fingerprints

The fingerprint is `sha256(rule | repo | file | job | step name or id | normalised evidence | discriminator)`. It deliberately excludes line numbers and step positions, so baselines and SARIF `partialFingerprints` (`wfguardFingerprint/v1`) still match after unrelated edits. GitHub code scanning tracks alerts with its own `primaryLocationLineHash` instead, which `upload-sarif` computes from the source, including inserting a step above. When two findings would otherwise be identical (two copies of the same unnamed step), the second and later ones get an occurrence suffix. The `Discriminator` separates several findings of the same rule on one line, such as two injected expressions. The accumulator keeps the most severe finding for each fingerprint.

Each finding has a **confidence** level as well as a severity. Defaults are `--min-severity high` and `--min-confidence medium`, so first-run output stays short and actionable. Wider audits lower these thresholds.

### 3.4 Online checks

Online mode is on when a token is available or the target is remote, and `--offline` turns it off. All calls are memoised per run.

- **Advisories:** `GET /advisories?ecosystem=actions&affects=a/b,c/d&type=reviewed|malware`. wfguard collects every referenced action first and queries in batches of 50, which cut a four-repository org scan from 85 s to 60 s.
- **Impostor commits:** a pinned SHA is accepted if a tag points at it. Otherwise wfguard compares it with the repository's branches (release-style names first) and the 10 newest tags, up to 40 comparisons; `behind` or `identical` means it is reachable. The commit is reported only when every branch was checked and none contains it. If the repository has more branches than could be checked, the commit is treated as reachable.
- **Archived or moved:** `GET /repos/{owner}/{repo}`. A rename is a repojacking risk. On a 404, wfguard checks the owner: a missing owner is high severity (the name can be re-registered); an existing owner means the repository is deleted or simply private, which is reported at low severity and low confidence, and not at all for the scanned repository's own owner or trusted orgs.
- **Failures are visible:** when an online check cannot run (bad token, rate limit), the report carries a warning naming the rule. Warnings appear in every format, including GitHub annotations and SARIF tool notifications.
- **Remote and organisation scans:** a recursive git tree plus blob fetches into an in-memory `fstest.MapFS`, with a bounded worker pool.

### 3.5 Fixer

Fixes are line edits (set, insert before, insert after, drop range) applied to the original lines, so comments, formatting and CRLF line endings outside the edit stay untouched. Env indirection resolves the step's effective shell (step, job defaults, workflow defaults, then runner OS) and only rewrites bash/sh and PowerShell steps and unambiguous JavaScript positions. After all edits to a file:

1. The result must parse.
2. The repository is re-scanned with the edited file. The edits to that file are rejected if a finding they claimed to fix is still reported, or if any new finding of **medium** severity or above appears.

The LLM fixer, when used, must pass the same checks and also remove at least one finding.

### 3.6 Suppression order

The order is: config `rules.<id>.disabled`, then the engine's severity remap, then config `ignore` entries (which need a reason, can carry an `until` expiry, and match by path glob), then inline `# wfguard: ignore[rule-ids] reason` (named rules only, no `*`; local scans only: remote and organisation scans do not honour comments in the scanned repository), then the baseline. Suppressed findings stay in the JSON report. They are left out of SARIF by default, because GitHub code scanning ignores SARIF `suppressions` and would open alerts for accepted risks; leaving them out lets the alert close on the next upload. `--sarif-include-suppressed` emits them with a `suppressions` entry for consumers that honour it. Warnings are raised for ignores without a reason, inline wildcards, expired ignores, unused inline ignores, and stale baseline entries. With no `--config`, remote and organisation scans load no policy at all, not even from the working directory.

## 4. Data sources

| Source | Used by | Notes |
|---|---|---|
| `internal/advisory/compromised.json` (embedded) | `compromised-action` | Curated from public incident write-ups (2025–2026). Every entry was checked against a GitHub advisory or, where none exists, at least two independent incident write-ups (December 2026). Entries carry the first clean version where one is published; the actions-cool, codfish and simonecorsi repositories have since been disabled by GitHub, so the only fix is to replace them. A tag reference to a listed action is always reported, because the incidents moved existing tags. Re-check the list against the primary sources before every release. |
| GitHub global advisories | `known-vulnerable-action` | `reviewed` and `malware` types; withdrawn advisories are ignored. |
| GitHub REST repos, tags, compare | `impostor-commit`, `archived-action`, the fixer | |
| Organisation and repository Actions settings | `--posture` | `actions/permissions`, `actions/permissions/workflow`, rulesets and branch protection. `sha_pinning_required` and `actions/permissions/fork-pr-contributor-approval` are newer fields; when they are missing, or any setting cannot be read (for example a 403 on branch protection), the check reports `unknown`. |
| Workflow lockfile (`.github/workflows/actions.lock`) | `unpinned-action`, `secrets-exposure`, `missing-lockfile`, the fixer, inventory, posture | GA since 2026-10-28 and generated by `gh actions-lock`. wfguard parses it (`workflow.ParseLockfile`). A step action counts as pinned when its workflow is onboarded with that `owner/repo@ref` and the dependency has a commit. Composite actions count as pinned when the dependency is locked. Reusable workflow calls are not covered. The fixer does not write SHA pins in lockfile repositories, because `gh actions-lock` keeps tags in workflows. The "Require lockfile" policy has no REST field yet, so posture only checks that the file exists. |

## 5. Adding a rule

1. Add a type in the right `internal/rules/*.go` file that implements `Meta()` and `Check(*Context) []findings.Finding`. Fill in all metadata: summary, description, remediation, references and CWE. A test enforces this.
2. Register it in `rules.All()`.
3. Add positive, negative and gated cases to `rules_test.go`. If the rule has a mechanical fix, add a fixture under `testdata/` and a strategy in `internal/fix`.
4. Run `make docs` so `docs/rules.md` is regenerated. CI fails if it is stale.

Rules must be pure functions of the `Repo`, the options and the `Online` interface; they must not do I/O themselves. Online rules declare `Online: true` and are skipped when offline.

## 6. Release and supply chain of wfguard itself

- All workflows in this repository pin actions by SHA, use `permissions: {}` at the top level, and disable credential persistence. CI scans the repository with the build under test.
- Releases are built by GoReleaser from `v*` tags in a `release` environment, without restoring any cache. Build provenance is attested with `actions/attest-build-provenance` over `checksums.txt`.
- GoReleaser creates the release as a draft; the workflow publishes it only after the attestation exists.
- The composite action (`action.yml`) installs the version named in the file itself, so a SHA pin of the action pins the binary. It checks the checksum and requires provenance signed by `release.yml` for that tag before running the binary. The release workflow refuses to run if `action.yml` does not name the tag being released.
- wfguard never loads `.env` implicitly (`--env-file` is explicit), so a scanned checkout cannot redirect API calls or tokens.
- The module path is `github.com/nshekhawat/wfguard/v2`.

## 7. Roadmap

| Area | Next steps |
|---|---|
| Analysis | Taint through `$GITHUB_OUTPUT`/step outputs and `needs.*.outputs`. Script files in the repo invoked from `run:`, such as `bash scripts/x.sh "$TITLE"`. Matrix values from untrusted input. Docker action `args`/`entrypoint`. |
| Rules | OIDC `sub` claim checks for cloud trust policies, where the trust policy is available. A `workflow_dispatch` input injection severity model. Detect `cache-mode` misuse. Dependabot or lockfile drift. |
| Fixes | Generate `permissions:` blocks from observed API usage. Split `pull_request_target` workflows into a build job plus a `workflow_run` job. Run `gh actions-lock` integration. |
| Org scale | Incremental org scans keyed by tree SHA. Report diffs between runs. Policy packs per repository tier. |
| Intel | Signed, auto-updating compromised-action feed (opt-in), with `--compromised-db` as the offline override. |
| LLM | Self-hosted model evaluation suite with precision and recall on a labelled corpus, and model triage of low-confidence findings. |
