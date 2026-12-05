// Package rules implements wfguard's deterministic checks.
//
// Every rule declares Meta (stable ID, default severity/confidence, docs,
// CWE and OpenSSF Scorecard mapping) and a Check over the whole repository,
// so rules can reason across files (reusable-workflow call graphs, cache
// sharing between workflows) as well as within one.
package rules

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/advisory"
	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// Category groups rules in docs and reports.
type Category string

const (
	CatInjection   Category = "injection"
	CatUntrusted   Category = "untrusted-code"
	CatSupplyChain Category = "supply-chain"
	CatCredentials Category = "credentials"
	CatPermissions Category = "permissions"
	CatRunners     Category = "runners"
	CatAI          Category = "ai-agents"
	CatMalicious   Category = "malicious-code"
	CatConfig      Category = "configuration"
)

// Meta describes a rule.
type Meta struct {
	ID          string
	Title       string
	Category    Category
	Severity    findings.Severity   // default severity
	Confidence  findings.Confidence // default confidence
	Summary     string              // one line
	Description string              // why it matters (markdown)
	Remediation string              // how to fix (markdown)
	References  []string
	CWE         []string // e.g. "CWE-78"
	Scorecard   string   // related OpenSSF Scorecard check, if any
	Online      bool     // needs GitHub API access
	AutoFix     bool     // `wfguard fix` can fix it deterministically
}

// Rule is one deterministic check.
type Rule interface {
	Meta() Meta
	Check(c *Context) []findings.Finding
}

// Options configures rule behaviour.
type Options struct {
	// TrustedOrgs augments the built-in trusted-publisher list.
	TrustedOrgs []string
	// Rules holds per-rule options from the config file, keyed by rule ID.
	Rules map[string]map[string]any
}

// Online is the subset of GitHub API lookups online rules need. Nil when
// running offline.
type Online interface {
	// Advisories returns GHSA advisories for an action repo ("owner/repo").
	Advisories(ctx context.Context, repo string) ([]advisory.Advisory, error)
	// CommitReachable reports whether sha is reachable from any branch or
	// tag of owner/repo (false => impostor commit from a fork).
	CommitReachable(ctx context.Context, repo, sha string) (bool, error)
	// TagsForCommit returns the tags of repo pointing at sha.
	TagsForCommit(ctx context.Context, repo, sha string) ([]string, error)
	// RepoInfo returns repository metadata (archived etc.).
	RepoInfo(ctx context.Context, repo string) (RepoInfo, error)
}

// RepoInfo is the repository metadata online rules use.
type RepoInfo struct {
	Archived bool
	Exists   bool
	// OwnerExists is only meaningful when Exists is false: it tells a
	// vanished owner (the name can be re-registered) from a repository that
	// is deleted, private, or not visible to the token.
	OwnerExists bool
	FullName    string // canonical name after redirects
}

// Context is passed to every rule.
type Context struct {
	Ctx         context.Context
	Repo        *workflow.Repo
	Opts        Options
	Compromised *advisory.DB
	Online      Online // nil when offline

	onlineErrs map[string]string
}

// OnlineError records that an online check could not run, so the report can
// say so instead of silently presenting an incomplete result as clean.
func (c *Context) OnlineError(rule string, err error) {
	if err == nil {
		return
	}
	if c.onlineErrs == nil {
		c.onlineErrs = map[string]string{}
	}
	if _, ok := c.onlineErrs[rule]; !ok {
		c.onlineErrs[rule] = err.Error()
	}
}

// Warnings returns one message per rule whose online checks failed.
func (c *Context) Warnings() []string {
	var out []string
	for _, rule := range workflow.SortedKeys(c.onlineErrs) {
		out = append(out, fmt.Sprintf("online check %s was incomplete: %s", rule, c.onlineErrs[rule]))
	}
	return out
}

// All returns every built-in rule, sorted by ID.
func All() []Rule {
	rs := []Rule{
		ExpressionInjection{},
		GitHubEnvInjection{},
		InputInjection{},
		UntrustedCheckout{},
		ArtifactPoisoning{},
		CachePoisoning{},
		BotConditions{},
		UnsoundCondition{},
		ExcessivePermissions{},
		SecretsInherit{},
		OverprovisionedSecrets{},
		SecretsExposure{},
		UnprotectedPublish{},
		LongLivedPublishToken{},
		Artipacked{},
		InsecureCommands{},
		UnpinnedAction{},
		CompromisedAction{},
		KnownVulnerableAction{},
		ImpostorCommit{},
		ArchivedAction{},
		UnpinnedImage{},
		RemoteScriptExecution{},
		MissingLockfile{},
		SelfHostedRunner{},
		AIAgentUntrustedInput{},
		SuspiciousExfiltration{},
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].Meta().ID < rs[j].Meta().ID })
	return rs
}

// ByID returns the rule with the given ID, or nil.
func ByID(id string) Rule {
	for _, r := range All() {
		if r.Meta().ID == id {
			return r
		}
	}
	return nil
}

// Run executes rules over c.Repo, skipping online rules when c.Online is nil.
func Run(c *Context, rs []Rule) []findings.Finding {
	var out []findings.Finding
	for _, r := range rs {
		if r.Meta().Online && c.Online == nil {
			continue
		}
		out = append(out, r.Check(c)...)
	}
	return out
}

// New builds a finding for meta m at a location. job/step may be nil.
func (c *Context) New(m Meta, wf *workflow.Workflow, job *workflow.Job, st *workflow.Step, p workflow.Pos) findings.Finding {
	f := findings.Finding{
		RuleID:     m.ID,
		Title:      m.Title,
		Severity:   m.Severity,
		Confidence: m.Confidence,
		File:       wf.Path,
		Line:       p.Line,
		Column:     p.Col,
		Source:     "rules",
	}
	if m.Online {
		f.Source = "online"
	}
	if job != nil && job.ID != "(composite)" {
		f.Job = job.ID
	}
	if st != nil {
		f.Step = StepLabel(st)
		if f.StepKey = st.Label(); f.StepKey == "" {
			f.StepKey = "-"
		}
		if !p.Valid() {
			f.Line, f.Column = st.Pos.Line, st.Pos.Col
		}
	} else if job != nil && !p.Valid() {
		f.Line, f.Column = job.Pos.Line, job.Pos.Col
	}
	return f
}

// StepLabel renders "step 3 (Checkout)".
func StepLabel(st *workflow.Step) string {
	if l := st.Label(); l != "" {
		return fmt.Sprintf("step %d (%s)", st.Index+1, l)
	}
	return fmt.Sprintf("step %d", st.Index+1)
}

// forEachStep calls fn for every step of every job of every workflow and
// local action in the repo.
func forEachStep(r *workflow.Repo, fn func(wf *workflow.Workflow, j *workflow.Job, st *workflow.Step)) {
	for _, wf := range r.All() {
		for _, j := range wf.Jobs {
			for _, st := range j.Steps {
				fn(wf, j, st)
			}
		}
	}
}

// excerpt collapses s to one line of at most n chars.
func excerpt(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// sourceLine returns the trimmed source line at p, for evidence.
func sourceLine(wf *workflow.Workflow, p workflow.Pos) string {
	return strings.TrimSpace(wf.Line(p.Line))
}

func optBool(o Options, rule, key string, def bool) bool {
	if m := o.Rules[rule]; m != nil {
		if v, ok := m[key].(bool); ok {
			return v
		}
	}
	return def
}

func optStrings(o Options, rule, key string) []string {
	m := o.Rules[rule]
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []any:
		var out []string
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	}
	return nil
}
