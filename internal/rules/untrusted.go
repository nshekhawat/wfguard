package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// ---- untrusted-checkout -----------------------------------------------------

// UntrustedCheckout is the "pwn request": a privileged workflow checks out
// and runs code from a pull request. Root cause of the TanStack, AsyncAPI,
// Shai-Hulud 2.0 (PostHog) and spotbugs → tj-actions compromises.
type UntrustedCheckout struct{}

func (UntrustedCheckout) Meta() Meta {
	return Meta{
		ID: "untrusted-checkout", Title: "Privileged workflow checks out and runs untrusted PR code",
		Category: CatUntrusted, Severity: findings.Critical, Confidence: findings.ConfHigh,
		Summary: "`pull_request_target` / `workflow_run` / `issue_comment` workflow checks out PR code, then executes it.",
		Description: "These triggers run in the base repository's context: secrets, a write-capable `GITHUB_TOKEN`, OIDC and the default-branch " +
			"cache scope. Checking out the PR head — via `actions/checkout` `ref:`, `gh pr checkout`, `git fetch origin pull/N/head` " +
			"— and then running *anything* that reads the workspace (install scripts, build tools, test runners, config files) " +
			"executes attacker code with those privileges. Path filters, comment keywords and labels are not security boundaries. " +
			"`actions/checkout` now refuses these checkouts unless `allow-unsafe-pr-checkout: true` is set, but older SHA pins, " +
			"`gh pr checkout` and `git fetch` bypass that protection.",
		Remediation: "Run untrusted code under `pull_request` (no secrets, read-only token). If a privileged step is needed, split it into a " +
			"`workflow_run` workflow that consumes only *data* (never code) from the unprivileged run, validates it, and never checks out the PR. " +
			"If maintainers must approve first, gate on a deployment `environment:` with required reviewers and check out the exact approved SHA.",
		References: []string{
			"https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/",
			"https://tanstack.com/blog/npm-supply-chain-compromise-postmortem",
		},
		CWE: []string{"CWE-829", "CWE-94"}, Scorecard: "Dangerous-Workflow",
	}
}

func (r UntrustedCheckout) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	for _, wf := range c.Repo.Workflows {
		var trig []string
		for _, t := range []string{"pull_request_target", "workflow_run", "issue_comment"} {
			if wf.On.Has(t) {
				trig = append(trig, t)
			}
		}
		if len(trig) == 0 {
			continue
		}
		for _, j := range wf.Jobs {
			for _, st := range j.Steps {
				how, ok := untrustedCheckout(st)
				unsafeOptIn := isCheckout(st) && strings.EqualFold(st.With.Value("allow-unsafe-pr-checkout"), "true")
				if !ok && !unsafeOptIn {
					continue
				}
				if !ok {
					how = "actions/checkout with `allow-unsafe-pr-checkout: true`"
				}
				f := c.New(m, wf, j, st, st.Pos)
				if kv, has := st.With.Get("ref"); has && isCheckout(st) {
					f.Line, f.Column = kv.Pos.Line, kv.Pos.Col
				}
				f.Evidence = fmt.Sprintf("on: %s\n%s", strings.Join(trig, ", "), how)
				exec, executes := executesAfter(j, st.Index)
				switch {
				case executes:
					f.Message = fmt.Sprintf("Checks out untrusted PR code (%s) under `%s`, then runs it via %s.", how, strings.Join(trig, "/"), describeStep(exec))
				default:
					f.Severity = findings.High
					f.Confidence = findings.ConfMedium
					f.Message = fmt.Sprintf("Checks out untrusted PR code (%s) under `%s`; any later tool that reads the workspace executes it.", how, strings.Join(trig, "/"))
				}
				if g, labelOnly := gate(j, st); g != "" {
					f.Severity = f.Severity.Lower()
					f.Message += " Guarded by " + g + "."
					if labelOnly || mutableRef(st.With.Value("ref")) {
						f.Message += " The ref is mutable, so the PR author can push new code after approval (TOCTOU); check out the exact approved `head.sha`."
					}
				}
				if isCheckout(st) && !strings.EqualFold(st.With.Value("persist-credentials"), "false") {
					f.Message += " The checkout also persists the GITHUB_TOKEN in .git/config, readable by the checked-out code."
				}
				f.Fix = "Use `pull_request` for building/testing PR code; keep privileged steps in a separate job or workflow that never executes PR content."
				out = append(out, f)
			}
		}
	}
	return out
}

func mutableRef(ref string) bool {
	n := workflow.Normalize(ref)
	return strings.Contains(n, "head.ref") || strings.Contains(n, "head_ref") || strings.Contains(n, "/merge") || strings.Contains(n, "head_branch")
}

func describeStep(st *workflow.Step) string {
	if st.IsRun() {
		return fmt.Sprintf("`%s` (%s)", excerpt(st.Run, 60), StepLabel(st))
	}
	return fmt.Sprintf("`%s` (%s)", st.Uses, StepLabel(st))
}

// ---- artifact-poisoning -----------------------------------------------------

// ArtifactPoisoning flags workflow_run workflows that download artifacts
// produced by an untrusted run and then execute or trust their content.
type ArtifactPoisoning struct{}

func (ArtifactPoisoning) Meta() Meta {
	return Meta{
		ID: "artifact-poisoning", Title: "Privileged workflow consumes artifacts from an untrusted run",
		Category: CatUntrusted, Severity: findings.High, Confidence: findings.ConfMedium,
		Summary: "`workflow_run` downloads artifacts from a PR-triggered run and later executes code or trusts the content.",
		Description: "Artifacts uploaded by a `pull_request` run are fully attacker-controlled. Extracting them into the workspace can overwrite " +
			"scripts, `package.json` or `.git` content that a later step runs; reading values from them (PR numbers, refs) into commands or " +
			"`$GITHUB_ENV` is an injection.",
		Remediation: "Download artifacts into a dedicated directory outside the workspace (e.g. `${{ runner.temp }}/artifacts`), treat them as " +
			"untrusted data, validate every value read from them, and never execute files from them.",
		References: []string{"https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/"},
		CWE:        []string{"CWE-829", "CWE-345"}, Scorecard: "Dangerous-Workflow",
	}
}

func (r ArtifactPoisoning) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	for _, wf := range c.Repo.Workflows {
		if !wf.On.Has("workflow_run") {
			continue
		}
		for _, j := range wf.Jobs {
			for _, st := range j.Steps {
				d := artifactDownload(st)
				if d == "" {
					continue
				}
				exec, ok := executesAfter(j, st.Index)
				if !ok {
					continue
				}
				f := c.New(m, wf, j, st, st.UsesPos)
				path := st.With.Value("path")
				if path == "" || path == "." || path == "./" || strings.Contains(path, "github.workspace") {
					f.Message = fmt.Sprintf("Downloads artifacts (%s) into the workspace, then runs %s; attacker files can replace what runs.", d, describeStep(exec))
				} else {
					f.Confidence = findings.ConfLow
					f.Severity = findings.Medium
					f.Message = fmt.Sprintf("Downloads artifacts (%s) to `%s`, then runs %s; ensure no artifact content is executed or interpolated.", d, path, describeStep(exec))
				}
				f.Evidence = sourceLine(wf, fpos(f))
				f.Fix = "Extract to `${{ runner.temp }}`, validate values strictly, never execute artifact content."
				out = append(out, f)
			}
		}
	}
	return out
}

// ---- cache-poisoning --------------------------------------------------------

// CachePoisoning flags release/publish jobs that restore caches when the
// repository also runs privileged untrusted workflows that can write to the
// same cache scope (Ultralytics, Clinejection, TanStack).
type CachePoisoning struct{}

func (CachePoisoning) Meta() Meta {
	return Meta{
		ID: "cache-poisoning", Title: "Release job restores a cache writable by untrusted workflows",
		Category: CatUntrusted, Severity: findings.High, Confidence: findings.ConfMedium,
		Summary: "A publishing job restores an Actions cache in a repository where untrusted-triggered workflows share the cache scope.",
		Description: "Any code running in the default-branch context (e.g. a `pull_request_target`, `issue_comment` or AI-triage workflow) can " +
			"write cache entries — even without `actions/cache` — using the runner's cache token. A later release job that restores a matching key " +
			"executes the poisoned content with publishing credentials. This chain compromised Ultralytics, Cline and TanStack.",
		Remediation: "Disable caching in release/publish jobs (e.g. `cache: ''` on setup actions, no `actions/cache`), or use `cache-mode: read` / " +
			"distinct key prefixes and ensure no untrusted-triggered workflow can execute attacker code.",
		References: []string{"https://adnanthekhan.com/2024/05/06/the-monsters-in-your-build-cache-github-actions-cache-poisoning/"},
		CWE:        []string{"CWE-349", "CWE-829"},
	}
}

func (r CachePoisoning) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var untrusted []string
	for _, wf := range c.Repo.Workflows {
		if len(wf.PrivilegedUntrustedTriggers()) > 0 {
			untrusted = append(untrusted, wf.Path)
		}
	}
	var out []findings.Finding
	for _, wf := range c.Repo.Workflows {
		for _, j := range wf.Jobs {
			pub, how := publishingJob(j)
			oidc := j.EffectivePermissions().Grants("id-token", "write")
			if pub == nil && !(oidc && releaseTriggered(wf)) {
				continue
			}
			for _, st := range j.Steps {
				if !restoresCache(st) {
					continue
				}
				f := c.New(m, wf, j, st, st.UsesPos)
				what := "publishes"
				if pub != nil {
					what = "publishes (`" + excerpt(how, 40) + "`)"
				} else {
					what = "has `id-token: write` on a release trigger"
				}
				if len(untrusted) > 0 {
					f.Message = fmt.Sprintf("Job %s and restores a cache via `%s`; %s can run in the default-branch cache scope and poison it.", what, st.Uses, strings.Join(untrusted, ", "))
				} else {
					f.Severity = findings.Low
					f.Message = fmt.Sprintf("Job %s and restores a cache via `%s`; any future untrusted-triggered workflow could poison it.", what, st.Uses)
				}
				f.Evidence = sourceLine(wf, fpos(f))
				f.Fix = "Do not restore caches in jobs that publish or hold release credentials."
				out = append(out, f)
			}
		}
	}
	return out
}

// ---- bot-conditions ---------------------------------------------------------

// BotConditions flags `github.actor == 'x[bot]'` checks, which an attacker
// can satisfy by making a bot the last actor on their PR.
type BotConditions struct{}

func (BotConditions) Meta() Meta {
	return Meta{
		ID: "bot-conditions", Title: "Spoofable bot actor check",
		Category: CatUntrusted, Severity: findings.High, Confidence: findings.ConfMedium,
		Summary: "`if: github.actor == '…[bot]'` trusts whoever triggered the event, not who authored the code.",
		Description: "`github.actor` is the account that triggered the run. An attacker can get Dependabot (or another bot) to update their PR, " +
			"making the bot the actor while the attacker controls the content. Auto-merge and auto-approve workflows gated this way are a confused deputy.",
		Remediation: "Check the PR author instead: `github.event.pull_request.user.login == 'dependabot[bot]'`, and for Dependabot use `dependabot/fetch-metadata`.",
		References:  []string{"https://www.synacktiv.com/publications/github-actions-exploitation-dependabot"},
		CWE:         []string{"CWE-290"},
	}
}

var botActorRe = regexp.MustCompile(`github\.(actor|triggering_actor)\s*==\s*'[^']*\[bot\]'|'[^']*\[bot\]'\s*==\s*github\.(actor|triggering_actor)`)

func (r BotConditions) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	check := func(wf *workflow.Workflow, j *workflow.Job, st *workflow.Step, cond string, p workflow.Pos) {
		if !botActorRe.MatchString(workflow.Normalize(cond)) {
			return
		}
		f := c.New(m, wf, j, st, p)
		if len(wf.PrivilegedUntrustedTriggers()) == 0 && !wf.On.Has("pull_request") {
			f.Severity = findings.Low
		}
		f.Message = "Condition trusts `github.actor`, which a PR author can make a bot account."
		f.Evidence = "if: " + cond
		f.Fix = "Compare `github.event.pull_request.user.login` (the PR author) instead of `github.actor`."
		out = append(out, f)
	}
	for _, wf := range c.Repo.Workflows {
		for _, j := range wf.Jobs {
			check(wf, j, nil, j.If, j.IfPos)
			for _, st := range j.Steps {
				check(wf, j, st, st.If, st.IfPos)
			}
		}
	}
	return out
}

// ---- unsound-condition ------------------------------------------------------

// UnsoundCondition flags `if:` values that always evaluate to true because
// an expression is embedded in a larger string.
type UnsoundCondition struct{}

func (UnsoundCondition) Meta() Meta {
	return Meta{
		ID: "unsound-condition", Title: "`if:` condition is always true",
		Category: CatUntrusted, Severity: findings.High, Confidence: findings.ConfHigh,
		Summary: "An `if:` mixes `${{ }}` with other text (or is a block scalar), producing a non-empty string that is always truthy.",
		Description: "`if: ${{ a }} && ${{ b }}` or a multi-line `if: |` block evaluates to a string, and any non-empty string is true. " +
			"Security gates written this way silently never block anything.",
		Remediation: "Write the whole condition as one expression: `if: ${{ a && b }}` or omit the braces: `if: a && b`.",
		CWE:         []string{"CWE-697"},
	}
}

func (r UnsoundCondition) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	check := func(wf *workflow.Workflow, j *workflow.Job, st *workflow.Step, cond string, p workflow.Pos) {
		if !strings.Contains(cond, "${{") {
			return
		}
		t := strings.TrimSpace(cond)
		exprs := workflow.Expressions(t)
		whole := len(exprs) == 1 && exprs[0].Offset == 0 && exprs[0].Len == len(t)
		if whole && !strings.HasSuffix(cond, "\n") {
			return
		}
		f := c.New(m, wf, j, st, p)
		f.Message = "The condition is a string containing an expression, so it is always true."
		f.Evidence = "if: " + excerpt(cond, 120)
		f.Fix = "Wrap the entire condition in a single `${{ }}` (or remove the braces) on one line."
		out = append(out, f)
	}
	for _, wf := range c.Repo.All() {
		for _, j := range wf.Jobs {
			check(wf, j, nil, j.If, j.IfPos)
			for _, st := range j.Steps {
				check(wf, j, st, st.If, st.IfPos)
			}
		}
	}
	return out
}
