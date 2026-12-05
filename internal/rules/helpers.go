package rules

import (
	"regexp"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// ---- trust ---------------------------------------------------------------

// trusted reports whether uses: comes from a trusted publisher: the
// built-in list, --trusted-org, or the scanned repository's own owner.
func (c *Context) trusted(uses string) bool {
	repo := workflow.ActionRepo(uses)
	if repo == "" {
		return true // local or docker — not a third-party action
	}
	owner := strings.SplitN(repo, "/", 2)[0]
	if c.Repo != nil && c.Repo.Owner != "" && strings.EqualFold(owner, c.Repo.Owner) {
		return true
	}
	if IsWellKnownOrg(owner) {
		return true
	}
	for _, o := range c.Opts.TrustedOrgs {
		if strings.EqualFold(strings.TrimSpace(o), owner) {
			return true
		}
	}
	return false
}

// IsWellKnownOrg reports whether owner is one of the large, security-staffed
// publishers whose tag-pinned actions are reported at low severity. Keep the
// list short: it lowers severity, it never hides compromise or injection.
func IsWellKnownOrg(owner string) bool {
	switch strings.ToLower(strings.TrimSpace(owner)) {
	case "actions", "github", "docker", "aws-actions", "azure", "google-github-actions",
		"hashicorp", "cloudflare", "microsoft":
		return true
	}
	return false
}

// ---- trigger-based severity -----------------------------------------------

// triggerSeverity maps a workflow's trigger surface to the severity of a
// code-execution primitive inside it:
//
//	privileged untrusted trigger (pull_request_target, issue_comment, ...) -> critical
//	any other trigger except fork-PR-only                                  -> high
//	only unprivileged PR triggers (no secrets, read-only token)             -> medium
//	composite action (caller unknown)                                       -> high
func triggerSeverity(wf *workflow.Workflow) findings.Severity {
	if wf.IsAction() {
		return findings.High
	}
	if len(wf.PrivilegedUntrustedTriggers()) > 0 {
		return findings.Critical
	}
	onlyUnpriv := len(wf.On.Events) > 0
	for ev := range wf.On.Events {
		isUnpriv := false
		for _, u := range workflow.Unprivileged {
			if ev == u {
				isUnpriv = true
			}
		}
		if !isUnpriv {
			onlyUnpriv = false
		}
	}
	if onlyUnpriv {
		return findings.Medium
	}
	return findings.High
}

// ---- gates ---------------------------------------------------------------

var (
	// A same-repository gate must exclude forks: `fork == true` or a
	// `!=` comparison selects them instead.
	sameRepoGate = regexp.MustCompile(`head\.repo\.full_name\s*==\s*(github\.repository|')|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name|head_repository\.full_name\s*==\s*(github\.repository|')|head\.repo\.fork\s*(==\s*false|!=\s*true)|!\s*github\.event\.pull_request\.head\.repo\.fork|head\.repo\.id\s*==\s*github\.event\.(repository|pull_request\.base\.repo)\.id`)
	assocGate    = regexp.MustCompile(`author_association`)
	// An actor allow-list compares the actor with a literal login, or looks
	// it up in a list. Bot logins are excluded in actorGated: anyone can make
	// Dependabot or Renovate the actor (see the bot-conditions rule).
	actorEqGate    = regexp.MustCompile(`(?:github\.(?:actor|triggering_actor)|github\.event\.(?:comment|sender|pull_request)\.user\.login|github\.event\.sender\.login)\s*==\s*'([^']*)'`)
	actorListGate  = regexp.MustCompile(`contains\(\s*fromjson\([^)]*\)\s*,\s*github\.(actor|triggering_actor|event\.[a-z_.]*\.login)`)
	labelGate      = regexp.MustCompile(`labels\.\*\.name|github\.event\.label\.name`)
	permissionGate = regexp.MustCompile(`(?i)getCollaboratorPermissionLevel|/collaborators/[^/]+/permission|actions-cool/check-user-permission|prince-chrismc/check-actor-permissions|check-permission`)
)

func actorGated(conds string) bool {
	if actorListGate.MatchString(conds) {
		return true
	}
	for _, m := range actorEqGate.FindAllStringSubmatch(conds, -1) {
		if !strings.HasSuffix(m[1], "[bot]") {
			return true
		}
	}
	return false
}

// gate describes how a job/step is guarded against outside triggering, or ""
// if no recognised guard exists. labelOnly is true when the only guard is a
// label check (approval-by-label, which is TOCTOU-prone).
func gate(j *workflow.Job, st *workflow.Step) (desc string, labelOnly bool) {
	conds := workflow.Normalize(j.If)
	if st != nil {
		conds += " " + workflow.Normalize(st.If)
	}
	switch {
	case sameRepoGate.MatchString(conds):
		return "same-repository check in `if:`", false
	case assocGate.MatchString(conds):
		return "author_association check in `if:`", false
	case actorGated(conds):
		return "actor allow-list in `if:`", false
	}
	// A previous step verifying the actor's permission also counts.
	for _, s := range j.Steps {
		if st != nil && s.Index >= st.Index {
			break
		}
		if permissionGate.MatchString(s.Uses + " " + s.Run + " " + s.With.Value("script")) {
			return "actor permission check in an earlier step", false
		}
	}
	if j.Environment != "" {
		return "deployment environment `" + j.Environment + "` (may require reviewer approval)", false
	}
	if labelGate.MatchString(conds) {
		return "label check in `if:`", true
	}
	return "", false
}

// ---- checkout / untrusted refs ---------------------------------------------

var untrustedRefRe = regexp.MustCompile(`github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/|github\.event\.pull_request\.(number|merge_commit_sha)|github\.event\.workflow_run\.(head_sha|head_branch|pull_requests)|github\.event\.issue\.number|github\.event\.number|github\.event\.check_suite\.head_sha|steps\.[^.]+\.outputs\.`)

var untrustedRepoRe = regexp.MustCompile(`github\.event\.pull_request\.head\.repo\.full_name|github\.event\.workflow_run\.head_repository\.full_name`)

var runCheckoutRe = regexp.MustCompile(`gh\s+pr\s+checkout|git\s+fetch\s+[^\n]*pull/|git\s+fetch\s+[^\n]*(head\.ref|head_ref|head\.sha)|git\s+(checkout|switch|reset)\s+[^\n]*\$\{\{\s*github\.event\.pull_request\.head|git\s+clone\s+[^\n]*head\.repo\.(clone_url|full_name)|git\s+(pull|merge)\s+[^\n]*pull/`)

func isCheckout(st *workflow.Step) bool {
	return st.ActionName() == "actions/checkout"
}

// untrustedCheckout reports whether st checks out attacker-controlled code
// and returns a short description of how.
func untrustedCheckout(st *workflow.Step) (how string, ok bool) {
	if isCheckout(st) {
		ref := workflow.Normalize(st.With.Value("ref"))
		repo := workflow.Normalize(st.With.Value("repository"))
		if m := untrustedRefRe.FindString(ref); m != "" {
			return "actions/checkout with `ref: " + st.With.Value("ref") + "`", true
		}
		if untrustedRepoRe.MatchString(repo) {
			return "actions/checkout with `repository: " + st.With.Value("repository") + "`", true
		}
		return "", false
	}
	if st.IsRun() {
		if m := runCheckoutRe.FindString(workflow.Normalize(st.Run)); m != "" {
			return "`" + strings.TrimSpace(m) + "` in a run step", true
		}
	}
	return "", false
}

// ---- publishing -------------------------------------------------------------

var publishRunRe = regexp.MustCompile(`\b(npm|pnpm|yarn|bun)\s+(publish|npm\s+publish)\b|\bnpx\s+(semantic-release|changeset\s+publish|lerna\s+publish)|\btwine\s+upload\b|\buv\s+publish\b|\bpoetry\s+publish\b|\bflit\s+publish\b|\bhatch\s+publish\b|\bcargo\s+publish\b|\bgem\s+push\b|\b(vsce|ovsx)\s+publish\b|\bdotnet\s+nuget\s+push\b|\bnuget\s+push\b|\bmvn\s+[^\n]*\bdeploy\b|\bgradlew?\s+[^\n]*\bpublish|\bgoreleaser\s+release\b|\bjsr\s+publish\b|\bdeno\s+publish\b`)

var dryRunRe = regexp.MustCompile(`--dry-run\b|\s-n\b|--dryrun\b`)

var publishActions = map[string]bool{
	"pypa/gh-action-pypi-publish":      true,
	"js-devtools/npm-publish":          true,
	"goreleaser/goreleaser-action":     true,
	"rubygems/release-gem":             true,
	"cycjimmy/semantic-release-action": true,
	"codfish/semantic-release-action":  true,
}

// publishStep reports whether st publishes a package to a registry.
func publishStep(st *workflow.Step) (string, bool) {
	if st.IsUses() {
		if publishActions[st.ActionName()] {
			return st.Uses, true
		}
		if st.ActionName() == "changesets/action" && st.With.Value("publish") != "" {
			return st.Uses + " (publish)", true
		}
		return "", false
	}
	for _, line := range strings.Split(st.Run, "\n") {
		if m := publishRunRe.FindString(line); m != "" && !dryRunRe.MatchString(line) {
			return m, true
		}
	}
	return "", false
}

// publishingJob returns the first publish step in j.
func publishingJob(j *workflow.Job) (*workflow.Step, string) {
	for _, st := range j.Steps {
		if how, ok := publishStep(st); ok {
			return st, how
		}
	}
	return nil, ""
}

var publishSecretRe = regexp.MustCompile(`(?i)secrets\.(npm_token|npm_auth_token|node_auth_token|npm_publish_token|pypi_[a-z_]*|twine_password|test_pypi[a-z_]*|cargo_registry_token|crates_io_token|vsce_pat|vsce_token|ovsx_pat|open_vsx_token|rubygems_api_key|gem_host_api_key|nuget_api_key|nuget_key|jsr_token)\b`)

// publishSecrets returns publish-token secret names visible to st.
func publishSecrets(st *workflow.Step) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		for _, m := range publishSecretRe.FindAllString(s, -1) {
			if !seen[strings.ToLower(m)] {
				seen[strings.ToLower(m)] = true
				out = append(out, m)
			}
		}
	}
	for _, kv := range st.VisibleEnv() {
		add(kv.Value)
	}
	for _, kv := range st.With {
		add(kv.Value)
	}
	add(st.Run)
	return out
}

// ---- secrets ---------------------------------------------------------------

var secretRefRe = regexp.MustCompile(`secrets\.([A-Za-z0-9_]+)`)

// secretNames returns non-GITHUB_TOKEN secret names referenced in s.
func secretNames(s string) []string {
	var out []string
	for _, m := range secretRefRe.FindAllStringSubmatch(s, -1) {
		if strings.EqualFold(m[1], "GITHUB_TOKEN") {
			continue
		}
		out = append(out, m[1])
	}
	return out
}

// ---- caches ---------------------------------------------------------------

// restoresCache reports whether st restores a GitHub Actions cache entry.
func restoresCache(st *workflow.Step) bool {
	if !st.IsUses() {
		return false
	}
	name := st.ActionName()
	ref := workflow.UsesRef(st.Uses)
	switch name {
	case "actions/cache", "actions/cache/restore", "swatinem/rust-cache", "mozilla-actions/sccache-action":
		return true
	case "actions/setup-node", "actions/setup-python", "actions/setup-java", "actions/setup-dotnet", "pnpm/action-setup":
		return st.With.Value("cache") != "" && st.With.Value("cache") != "false"
	case "actions/setup-go":
		c := st.With.Value("cache")
		if c != "" {
			return c != "false"
		}
		// setup-go caches by default from v4.
		v := strings.TrimPrefix(st.UsesComment, "v")
		if !workflow.IsSHA(ref) {
			v = strings.TrimPrefix(ref, "v")
		}
		return v != "" && v[0] >= '4' && v[0] <= '9'
	case "astral-sh/setup-uv":
		return st.With.Value("enable-cache") == "true"
	case "ruby/setup-ruby":
		return st.With.Value("bundler-cache") == "true"
	}
	return false
}

// ---- misc ------------------------------------------------------------------

// releaseTriggered reports whether the workflow runs on releases or tag pushes.
func releaseTriggered(wf *workflow.Workflow) bool {
	if wf.On.Has("release") {
		return true
	}
	return len(wf.On.Filter("push", "tags")) > 0
}

// executesAfter reports whether any step after index i runs code (a run
// step, a local action, or a build/setup action consuming the workspace).
func executesAfter(j *workflow.Job, i int) (*workflow.Step, bool) {
	for _, st := range j.Steps {
		if st.Index <= i {
			continue
		}
		if st.IsRun() || workflow.IsLocalUses(st.Uses) {
			return st, true
		}
		if st.IsUses() && buildActionRe.MatchString(st.ActionName()) {
			return st, true
		}
	}
	return nil, false
}

var buildActionRe = regexp.MustCompile(`^(docker/build-push-action|gradle/|github/codeql-action/(autobuild|analyze)|actions/github-script|bahmutov/npm-install|borales/actions-yarn|pnpm/action-setup|goreleaser/|pypa/cibuildwheel|cypress-io/github-action|microsoft/playwright|nwtgck/actions-netlify|netlify/actions|amondnet/vercel-action|jakejarvis/s3-sync-action|peaceiris/actions-gh-pages|sonarsource/|super-linter/|github/super-linter|reviewdog/|golangci/golangci-lint-action|treosh/lighthouse-ci-action|preactjs/compressed-size-action|andresz1/size-limit-action|ai/size-limit)`)
