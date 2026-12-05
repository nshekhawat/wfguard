package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

func fpos(f findings.Finding) workflow.Pos { return workflow.Pos{Line: f.Line, Col: f.Column} }

// ---- excessive-permissions --------------------------------------------------

// ExcessivePermissions flags write-all tokens and missing permissions on
// workflows exposed to untrusted triggers.
type ExcessivePermissions struct{}

func (ExcessivePermissions) Meta() Meta {
	return Meta{
		ID: "excessive-permissions", Title: "Overly broad GITHUB_TOKEN permissions",
		Category: CatPermissions, Severity: findings.Medium, Confidence: findings.ConfHigh,
		Summary: "`permissions: write-all`, or no `permissions:` block on a workflow reachable by outsiders.",
		Description: "Without a `permissions:` block the token gets the repository/organization default, which is still read-write in many " +
			"older organizations. Every other vulnerability in a workflow is amplified by what the token can do: push code, create releases, " +
			"approve PRs, or dispatch other workflows (the Nx s1ngularity chain).",
		Remediation: "Declare `permissions: {}` (or `contents: read`) at the workflow level and grant the minimum per job.",
		References:  []string{"https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/controlling-permissions-for-github_token"},
		CWE:         []string{"CWE-250", "CWE-732"}, Scorecard: "Token-Permissions", AutoFix: false,
	}
}

func (r ExcessivePermissions) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	for _, wf := range c.Repo.Workflows {
		privileged := len(wf.PrivilegedUntrustedTriggers()) > 0
		if wf.Permissions.All == "write-all" {
			f := c.New(m, wf, nil, nil, wf.Permissions.Pos)
			if privileged {
				f.Severity = findings.High
			}
			f.Message = "Workflow grants `write-all` to every job's GITHUB_TOKEN."
			f.Evidence = "permissions: write-all"
			f.Fix = "Replace with explicit minimal scopes, e.g. `permissions: { contents: read }`."
			out = append(out, f)
		}
		for _, j := range wf.Jobs {
			if j.Permissions.All == "write-all" {
				f := c.New(m, wf, j, nil, j.Permissions.Pos)
				if privileged {
					f.Severity = findings.High
				}
				f.Message = fmt.Sprintf("Job `%s` grants `write-all`.", j.ID)
				f.Evidence = "permissions: write-all"
				f.Fix = "Grant only the scopes this job needs."
				out = append(out, f)
			}
		}
		if wf.Permissions.Set {
			continue
		}
		var missing []string
		for _, j := range wf.Jobs {
			if !j.Permissions.Set && !j.IsCall() {
				missing = append(missing, j.ID)
			}
		}
		if len(missing) == 0 {
			continue
		}
		f := c.New(m, wf, nil, nil, workflow.Pos{Line: 1, Col: 1})
		if wf.On.Pos.Valid() {
			f.Line, f.Column = wf.On.Pos.Line, wf.On.Pos.Col
		}
		f.Message = fmt.Sprintf("No `permissions:` block; job(s) %s inherit the repository default token permissions.", strings.Join(missing, ", "))
		f.Evidence = "on: " + strings.Join(wf.On.Names(), ", ")
		f.Fix = "Add `permissions: {}` at the top level and grant per-job scopes."
		if privileged {
			f.Message += " The workflow runs on " + strings.Join(wf.PrivilegedUntrustedTriggers(), ", ") + ", where outsiders influence execution."
		} else {
			f.Severity = findings.Low
		}
		out = append(out, f)
	}
	return out
}

// ---- secrets-inherit --------------------------------------------------------

// SecretsInherit flags `secrets: inherit` on reusable-workflow calls.
type SecretsInherit struct{}

func (SecretsInherit) Meta() Meta {
	return Meta{
		ID: "secrets-inherit", Title: "Reusable workflow receives all secrets",
		Category: CatCredentials, Severity: findings.Medium, Confidence: findings.ConfHigh,
		Summary: "`secrets: inherit` passes every repository, environment and organization secret to the called workflow.",
		Description: "The callee — and every action it uses — can read all secrets, not just the ones it needs. For third-party reusable " +
			"workflows this hands your whole secret store to code you don't control (high); for the same organization it is medium; " +
			"for workflows in the same repository it is low.",
		Remediation: "Pass secrets explicitly: `secrets: { NPM_TOKEN: ${{ secrets.NPM_TOKEN }} }`.",
		CWE:         []string{"CWE-200", "CWE-272"},
	}
}

func (r SecretsInherit) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	for _, wf := range c.Repo.Workflows {
		for _, j := range wf.Jobs {
			if !j.SecretsInherit {
				continue
			}
			f := c.New(m, wf, j, nil, j.SecretsPos)
			f.Message = fmt.Sprintf("Job passes all secrets to `%s`.", j.Uses)
			switch {
			case workflow.IsLocalUses(j.Uses):
				f.Severity = findings.Low
				f.Message += " The callee lives in this repository, but every job and action it runs can read all secrets."
			case !c.trusted(j.Uses):
				f.Severity = findings.High
				f.Message += " The callee is a third-party workflow."
			}
			f.Evidence = "uses: " + j.Uses + "\nsecrets: inherit"
			f.Fix = "List only the secrets the called workflow needs under `secrets:`."
			out = append(out, f)
		}
	}
	return out
}

// ---- overprovisioned-secrets ------------------------------------------------

// OverprovisionedSecrets flags `toJSON(secrets)` and dynamic secret access,
// which load every secret into the job.
type OverprovisionedSecrets struct{}

func (OverprovisionedSecrets) Meta() Meta {
	return Meta{
		ID: "overprovisioned-secrets", Title: "All secrets exposed to a job",
		Category: CatCredentials, Severity: findings.Medium, Confidence: findings.ConfHigh,
		Summary: "`toJSON(secrets)` or `secrets[...]` makes every secret available to the job.",
		Description: "GitHub only injects secrets a job references. `toJSON(secrets)` or computed indexing references all of them, so any " +
			"compromise of the job (a poisoned action, an injection) leaks the whole secret store. GhostAction-style malicious workflows use this pattern.",
		Remediation: "Reference only the specific secrets needed.",
		CWE:         []string{"CWE-200"},
	}
}

var allSecretsRe = regexp.MustCompile(`(?i)tojson\(\s*secrets\s*\)|secrets\[`)

func (r OverprovisionedSecrets) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	forEachStep(c.Repo, func(wf *workflow.Workflow, j *workflow.Job, st *workflow.Step) {
		texts := []struct {
			s string
			p workflow.Pos
		}{{st.Run, st.RunPos}}
		for _, kv := range append(append(workflow.Map{}, st.With...), st.Env.Entries...) {
			texts = append(texts, struct {
				s string
				p workflow.Pos
			}{kv.Value, kv.Pos})
		}
		for _, t := range texts {
			if loc := allSecretsRe.FindStringIndex(t.s); loc != nil {
				p := t.p
				if t.s == st.Run {
					p = wf.PosIn(st.RunNode, loc[0])
				}
				f := c.New(m, wf, j, st, p)
				f.Message = "Expression exposes every secret to this step."
				f.Evidence = sourceLine(wf, p)
				f.Fix = "Reference individual secrets instead of `toJSON(secrets)` / `secrets[...]`."
				out = append(out, f)
				return
			}
		}
	})
	return out
}

// ---- secrets-exposure -------------------------------------------------------

// SecretsExposure flags long-lived secrets handed to an unpinned third-party
// action: retagging the action (tj-actions, trivy-action) steals them.
type SecretsExposure struct{}

func (SecretsExposure) Meta() Meta {
	return Meta{
		ID: "secrets-exposure", Title: "Secret passed to an unpinned third-party action",
		Category: CatCredentials, Severity: findings.High, Confidence: findings.ConfHigh,
		Summary: "A secret is given (via `with:` or `env:`) to a third-party action referenced by a mutable tag or branch.",
		Description: "Whoever controls the action's tags controls what code receives the secret. In 2026 alone, tags of trivy-action, " +
			"Checkmarx, xygeni and actions-cool actions were force-pushed to credential stealers.",
		Remediation: "Pin the action to a full commit SHA (`wfguard fix` does this) and keep a version comment for updates.",
		CWE:         []string{"CWE-829", "CWE-522"}, Scorecard: "Pinned-Dependencies", AutoFix: true,
	}
}

func (r SecretsExposure) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	forEachStep(c.Repo, func(wf *workflow.Workflow, j *workflow.Job, st *workflow.Step) {
		if !st.IsUses() || workflow.ActionRepo(st.Uses) == "" {
			return
		}
		if workflow.IsSHA(workflow.UsesRef(st.Uses)) || c.trusted(st.Uses) || c.Repo.Lockfile.Locked(wf.Path, st.Uses) {
			return
		}
		var names []string
		for _, kv := range append(append(workflow.Map{}, st.With...), st.Env.Entries...) {
			names = append(names, secretNames(kv.Value)...)
		}
		if len(names) == 0 {
			return
		}
		f := c.New(m, wf, j, st, st.UsesPos)
		f.Message = fmt.Sprintf("Secret(s) %s are passed to `%s`, which is not pinned to a commit SHA.", strings.Join(uniq(names), ", "), st.Uses)
		f.Evidence = "uses: " + st.Uses
		f.Fix = "Pin `" + workflow.ActionName(st.Uses) + "` to a full commit SHA."
		out = append(out, f)
	})
	return out
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ---- unprotected-publish ----------------------------------------------------

// UnprotectedPublish flags registry publishing from a job without a
// deployment environment: anyone who can push a branch (or edit a
// workflow) can mint the publish identity. Red Hat "Miasma", SAP @cap-js,
// Bitwarden CLI and GHAPPIER all followed this pattern in 2026.
type UnprotectedPublish struct{}

func (UnprotectedPublish) Meta() Meta {
	return Meta{
		ID: "unprotected-publish", Title: "Package publishing without a protected environment",
		Category: CatCredentials, Severity: findings.High, Confidence: findings.ConfMedium,
		Summary: "A job publishes to a registry with OIDC or a registry token but has no `environment:`.",
		Description: "Trusted publishing (OIDC) removes long-lived tokens, but if the registry's trusted-publisher config and the job are not " +
			"bound to a protected environment, any branch — including one pushed by a hijacked contributor account — can mint a valid " +
			"publish identity, and the result carries valid provenance. Environments add branch restrictions and required reviewers.",
		Remediation: "Add `environment: release` (with deployment branch rules and required reviewers) to the job, and constrain the registry's " +
			"trusted publisher to that workflow file *and* environment.",
		References: []string{
			"https://docs.github.com/en/actions/managing-workflow-runs-and-deployments/managing-deployments/managing-environments-for-deployment",
			"https://labs.boostsecurity.io/articles/trusted-publishing-untrusted-branch-red-hat-npm/",
		},
		CWE: []string{"CWE-284", "CWE-269"},
	}
}

func (r UnprotectedPublish) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	for _, wf := range c.Repo.Workflows {
		for _, j := range wf.Jobs {
			if j.Environment != "" {
				continue
			}
			st, how := publishingJob(j)
			if st == nil {
				continue
			}
			oidc := j.EffectivePermissions().Grants("id-token", "write")
			tokens := publishSecrets(st)
			if !oidc && len(tokens) == 0 {
				continue
			}
			f := c.New(m, wf, j, st, st.Pos)
			cred := "OIDC (`id-token: write`)"
			if !oidc {
				cred = strings.Join(tokens, ", ")
			}
			f.Message = fmt.Sprintf("Job `%s` publishes (`%s`) using %s without a deployment environment.", j.ID, excerpt(how, 50), cred)
			if wf.On.Has("workflow_dispatch") || (wf.On.Has("push") && len(wf.On.Filter("push", "branches")) == 0 && len(wf.On.Filter("push", "tags")) == 0) {
				f.Severity = findings.Critical
				f.Message += " It can be triggered from any branch."
			}
			f.Evidence = sourceLine(wf, fpos(f))
			f.Fix = "Add `environment:` with required reviewers and branch rules; bind the registry trusted publisher to it."
			out = append(out, f)
		}
	}
	return out
}

// ---- long-lived-publish-token -----------------------------------------------

// LongLivedPublishToken flags registry tokens stored as secrets where
// trusted publishing (OIDC) is available.
type LongLivedPublishToken struct{}

func (LongLivedPublishToken) Meta() Meta {
	return Meta{
		ID: "long-lived-publish-token", Title: "Long-lived registry token used for publishing",
		Category: CatCredentials, Severity: findings.Medium, Confidence: findings.ConfMedium,
		Summary: "Publishing uses a stored registry token (NPM_TOKEN, PYPI_API_TOKEN, ...) instead of trusted publishing.",
		Description: "Stored tokens outlive the job, are harvestable by any compromised step, and were the payoff in LiteLLM, Telnyx, Shai-Hulud " +
			"and Nx. npm, PyPI, RubyGems and crates.io support OIDC trusted publishing, which mints a short-lived, workflow-bound credential.",
		Remediation: "Configure trusted publishing on the registry, grant `id-token: write` to the publish job only, and delete the stored token.",
		References:  []string{"https://docs.pypi.org/trusted-publishers/", "https://docs.npmjs.com/trusted-publishers"},
		CWE:         []string{"CWE-798", "CWE-522"},
	}
}

func (r LongLivedPublishToken) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	for _, wf := range c.Repo.Workflows {
		for _, j := range wf.Jobs {
			for _, st := range j.Steps {
				if _, ok := publishStep(st); !ok {
					continue
				}
				tokens := publishSecrets(st)
				if len(tokens) == 0 {
					continue
				}
				f := c.New(m, wf, j, st, st.Pos)
				f.Message = fmt.Sprintf("Publishes with stored token(s) %s.", strings.Join(tokens, ", "))
				f.Evidence = sourceLine(wf, st.Pos)
				f.Fix = "Switch to OIDC trusted publishing and remove the stored token."
				out = append(out, f)
			}
		}
	}
	return out
}

// ---- artipacked -------------------------------------------------------------

// Artipacked flags actions/checkout persisting the token into .git/config,
// especially when the workspace is then uploaded as an artifact.
type Artipacked struct{}

func (Artipacked) Meta() Meta {
	return Meta{
		ID: "artipacked", Title: "Checkout persists credentials",
		Category: CatCredentials, Severity: findings.Low, Confidence: findings.ConfHigh,
		Summary: "`actions/checkout` without `persist-credentials: false` stores the token in `.git/config`.",
		Description: "The persisted token is readable by every later step and is leaked if the workspace is uploaded as an artifact (ArtiPACKED). " +
			"Severity is high when the same job uploads the workspace.",
		Remediation: "Set `persist-credentials: false` on `actions/checkout` and pass a token explicitly only to steps that push. `wfguard fix` adds it.",
		References:  []string{"https://unit42.paloaltonetworks.com/github-repo-artifacts-leak-tokens/"},
		CWE:         []string{"CWE-522", "CWE-312"}, AutoFix: true,
	}
}

func (r Artipacked) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	for _, wf := range c.Repo.All() {
		for _, j := range wf.Jobs {
			for _, st := range j.Steps {
				if !isCheckout(st) || strings.EqualFold(st.With.Value("persist-credentials"), "false") {
					continue
				}
				f := c.New(m, wf, j, st, st.UsesPos)
				f.Message = "Checkout persists the GITHUB_TOKEN into .git/config."
				for _, up := range j.Steps {
					if up.Index > st.Index && up.ActionName() == "actions/upload-artifact" && uploadsWorkspace(up.With.Value("path")) {
						f.Severity = findings.High
						f.Message = fmt.Sprintf("Checkout persists the GITHUB_TOKEN, and %s uploads the workspace (`path: %s`) including .git/config.", StepLabel(up), up.With.Value("path"))
						break
					}
				}
				f.Evidence = "uses: " + st.Uses
				f.Fix = "Add `persist-credentials: false` under `with:`."
				out = append(out, f)
			}
		}
	}
	return out
}

func uploadsWorkspace(p string) bool {
	for _, line := range strings.Split(p, "\n") {
		l := strings.TrimSpace(line)
		if l == "." || l == "./" || l == "*" || l == "**" || strings.Contains(l, "github.workspace") || strings.Contains(l, ".git") {
			return true
		}
	}
	return false
}

// ---- insecure-commands ------------------------------------------------------

// InsecureCommands flags ACTIONS_ALLOW_UNSECURE_COMMANDS, which re-enables
// stdout-driven ::set-env / ::add-path.
type InsecureCommands struct{}

func (InsecureCommands) Meta() Meta {
	return Meta{
		ID: "insecure-commands", Title: "Deprecated insecure workflow commands enabled",
		Category: CatInjection, Severity: findings.High, Confidence: findings.ConfHigh,
		Summary:     "`ACTIONS_ALLOW_UNSECURE_COMMANDS: true` lets anything printed to stdout set env vars and PATH.",
		Description: "Any tool that echoes attacker-controlled text (a PR title, a test name, a log line) can emit `::set-env` and take over later steps.",
		Remediation: "Remove the variable and use `$GITHUB_ENV` / `$GITHUB_PATH` files.",
		References:  []string{"https://github.blog/changelog/2020-10-01-github-actions-deprecating-set-env-and-add-path-commands/"},
		CWE:         []string{"CWE-77"},
	}
}

func (r InsecureCommands) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	report := func(wf *workflow.Workflow, j *workflow.Job, st *workflow.Step, env workflow.Env) {
		if kv, ok := env.Entries.Get("ACTIONS_ALLOW_UNSECURE_COMMANDS"); ok && strings.EqualFold(strings.TrimSpace(kv.Value), "true") {
			f := c.New(m, wf, j, st, kv.Pos)
			f.Message = "Insecure workflow commands are enabled."
			f.Evidence = "ACTIONS_ALLOW_UNSECURE_COMMANDS: true"
			f.Fix = "Remove ACTIONS_ALLOW_UNSECURE_COMMANDS."
			out = append(out, f)
		}
	}
	for _, wf := range c.Repo.All() {
		report(wf, nil, nil, wf.Env)
		for _, j := range wf.Jobs {
			report(wf, j, nil, j.Env)
			for _, st := range j.Steps {
				report(wf, j, st, st.Env)
			}
		}
	}
	return out
}
