// Package engine runs wfguard's deterministic pipeline over one repository:
// rule selection, execution, severity remapping, fingerprinting and
// suppression. The CLI, the fixer's verification step and tests share it.
package engine

import (
	"context"
	"strconv"
	"time"

	"github.com/nshekhawat/wfguard/v2/internal/advisory"
	"github.com/nshekhawat/wfguard/v2/internal/config"
	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/rules"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// Options configures a scan.
type Options struct {
	Config      *config.Config
	TrustedOrgs []string
	Online      rules.Online // nil => offline rules only
	Compromised *advisory.DB
	// Only restricts the run to these rule IDs (empty = all).
	Only []string
	// Disable skips these rule IDs (in addition to config).
	Disable []string
}

// RuleSet returns the rules enabled by opts.
func (o Options) RuleSet() []rules.Rule {
	only := set(o.Only)
	off := set(o.Disable)
	var out []rules.Rule
	for _, r := range rules.All() {
		id := r.Meta().ID
		if len(only) > 0 && !only[id] {
			continue
		}
		if off[id] || (o.Config != nil && o.Config.RuleDisabled(id)) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func set(xs []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// Run executes the rules over repo and returns deduplicated, fingerprinted
// findings (not yet suppressed). repoName is stamped on findings for
// multi-repository scans ("" for single-repo scans).
func Run(ctx context.Context, repo *workflow.Repo, repoName string, o Options) []findings.Finding {
	cfg := o.Config
	if cfg == nil {
		cfg = &config.Config{}
	}
	db := o.Compromised
	if db == nil {
		db = advisory.Builtin()
	}
	trusted := append(append([]string{}, cfg.TrustedOrgs...), o.TrustedOrgs...)
	rc := &rules.Context{
		Ctx:         ctx,
		Repo:        repo,
		Opts:        rules.Options{TrustedOrgs: trusted, Rules: cfg.RuleOptions()},
		Compromised: db,
		Online:      o.Online,
	}
	raw := rules.Run(rc, o.RuleSet())
	cfg.Remap(raw)
	acc := findings.NewAccumulator()
	for _, f := range raw {
		f.Repo = repoName
		acc.Add(f)
	}
	return acc.All()
}

// Suppress applies config ignores, inline comments and an optional baseline.
// It returns human-readable warnings (expired ignores, missing reasons,
// unused ignore comments, stale baseline entries).
func Suppress(fs []findings.Finding, repo *workflow.Repo, cfg *config.Config, bl *config.Baseline, now time.Time) []string {
	if cfg == nil {
		cfg = &config.Config{}
	}
	var out []string
	for _, w := range cfg.Suppress(fs, repo, now) {
		out = append(out, w.String())
	}
	if bl != nil {
		if stale := bl.Apply(fs); stale > 0 {
			out = append(out, staleMsg(stale))
		}
	}
	return out
}

func staleMsg(n int) string {
	if n == 1 {
		return "1 baseline entry no longer matches a finding (fixed?); regenerate the baseline to drop it"
	}
	return strconv.Itoa(n) + " baseline entries no longer match a finding (fixed?); regenerate the baseline to drop them"
}
