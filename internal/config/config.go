// Package config loads wfguard's policy file (.wfguard.yml) and applies
// suppressions: config-level ignores (with mandatory reason and optional
// expiry), inline `# wfguard: ignore[...]` comments, and baselines.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// FileNames are searched (in order) at the repository root.
var FileNames = []string{".wfguard.yml", ".wfguard.yaml", ".github/wfguard.yml", ".github/wfguard.yaml"}

// Config is the policy file schema.
type Config struct {
	MinSeverity   string   `yaml:"min-severity"`
	MinConfidence string   `yaml:"min-confidence"`
	FailOn        string   `yaml:"fail-on"`
	TrustedOrgs   []string `yaml:"trusted-orgs"`
	// CompromisedDB is an extra JSON file of compromised actions.
	CompromisedDB string `yaml:"compromised-db"`
	// Rules holds per-rule settings keyed by rule ID. Recognised keys:
	// disabled (bool), severity (string); anything else is passed to the
	// rule as an option.
	Rules  map[string]map[string]any `yaml:"rules"`
	Ignore []Ignore                  `yaml:"ignore"`

	// Path is where the config was loaded from ("" if defaults).
	Path string `yaml:"-"`
}

// Ignore suppresses findings of a rule, optionally limited to paths.
type Ignore struct {
	Rule   string   `yaml:"rule"`
	Paths  []string `yaml:"paths"`
	Reason string   `yaml:"reason"`
	Until  string   `yaml:"until"` // YYYY-MM-DD; expired ignores stop applying
}

// Load reads the config at p, or discovers one under root when p is "".
// A missing file yields an empty config.
func Load(p, root string) (*Config, error) {
	// With no explicit path and no repository root (remote and org scans),
	// nothing is loaded: falling back to the working directory would apply
	// whatever policy happens to sit there.
	if p == "" && root != "" {
		for _, n := range FileNames {
			cand := filepath.Join(root, n)
			if _, err := os.Stat(cand); err == nil {
				p = cand
				break
			}
		}
	}
	cfg := &Config{}
	if p == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	cfg.Path = p
	return cfg, cfg.Validate()
}

// Validate checks enums and ignore entries.
func (c *Config) Validate() error {
	for _, s := range []string{c.MinSeverity, c.FailOn} {
		if s != "" {
			if _, err := findings.ParseSeverity(s); err != nil {
				return err
			}
		}
	}
	if c.MinConfidence != "" {
		if _, err := findings.ParseConfidence(c.MinConfidence); err != nil {
			return err
		}
	}
	for i, ig := range c.Ignore {
		if ig.Rule == "" {
			return fmt.Errorf("ignore[%d]: rule is required", i)
		}
		if strings.TrimSpace(ig.Reason) == "" {
			return fmt.Errorf("ignore[%d] (%s): reason is required", i, ig.Rule)
		}
		if ig.Until != "" {
			if _, err := time.Parse("2006-01-02", ig.Until); err != nil {
				return fmt.Errorf("ignore[%d] (%s): until must be YYYY-MM-DD", i, ig.Rule)
			}
		}
	}
	for id, m := range c.Rules {
		if s, ok := m["severity"].(string); ok {
			if _, err := findings.ParseSeverity(s); err != nil {
				return fmt.Errorf("rules.%s.severity: %w", id, err)
			}
		}
	}
	return nil
}

// RuleDisabled reports whether a rule is disabled in config.
func (c *Config) RuleDisabled(id string) bool {
	v, _ := c.Rules[id]["disabled"].(bool)
	return v
}

// RuleOptions returns the per-rule options map (including the reserved keys).
func (c *Config) RuleOptions() map[string]map[string]any { return c.Rules }

// Remap applies `rules.<id>.severity` overrides.
func (c *Config) Remap(fs []findings.Finding) {
	for i := range fs {
		if s, ok := c.Rules[fs[i].RuleID]["severity"].(string); ok {
			sev, _ := findings.ParseSeverity(s)
			fs[i].Severity = sev
		}
	}
}

// Warning is a non-fatal problem found while applying suppressions.
type Warning struct {
	File string
	Line int
	Msg  string
}

func (w Warning) String() string {
	if w.Line > 0 {
		return fmt.Sprintf("%s:%d: %s", w.File, w.Line, w.Msg)
	}
	return w.Msg
}

// Suppress marks findings suppressed by config ignores and, when
// trustInline is set, inline comments. Inline comments must not be trusted
// for repositories the user does not control (remote and org scans): the
// scanned repository could silence its own findings. now is injected for
// testability.
func (c *Config) Suppress(fs []findings.Finding, repo *workflow.Repo, now time.Time, trustInline bool) []Warning {
	var warns []Warning
	active := c.Ignore[:0:0]
	for _, ig := range c.Ignore {
		if ig.Until != "" {
			t, _ := time.Parse("2006-01-02", ig.Until)
			if now.After(t.Add(24 * time.Hour)) {
				warns = append(warns, Warning{Msg: fmt.Sprintf("config ignore for %s expired on %s; findings are reported again", ig.Rule, ig.Until)})
				continue
			}
		}
		active = append(active, ig)
	}
	inline, iw := map[inlineKey]*directive{}, []Warning(nil)
	if trustInline {
		inline, iw = inlineIgnores(repo)
	}
	warns = append(warns, iw...)

	for i := range fs {
		f := &fs[i]
		for _, ig := range active {
			if ig.Rule != f.RuleID && ig.Rule != "*" {
				continue
			}
			if len(ig.Paths) > 0 && !matchAny(ig.Paths, f.File) {
				continue
			}
			f.Suppressed, f.SuppressedReason = true, "config: "+ig.Reason
			break
		}
		if f.Suppressed || f.Line == 0 {
			continue
		}
		for _, l := range []int{f.Line, f.Line - 1} {
			if d, ok := inline[inlineKey{f.File, l}]; ok && d.rules[f.RuleID] {
				f.Suppressed, f.SuppressedReason = true, "inline: "+d.reason
				d.used = true
				break
			}
		}
	}
	keys := make([]inlineKey, 0, len(inline))
	for k := range inline {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].file != keys[j].file {
			return keys[i].file < keys[j].file
		}
		return keys[i].line < keys[j].line
	})
	for _, k := range keys {
		if !inline[k].used {
			warns = append(warns, Warning{File: k.file, Line: k.line, Msg: "unused wfguard ignore comment"})
		}
	}
	return warns
}

func matchAny(globs []string, p string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, p); ok || g == p || strings.HasPrefix(p, strings.TrimSuffix(g, "**")) && strings.HasSuffix(g, "**") {
			return true
		}
	}
	return false
}

type inlineKey struct {
	file string
	line int
}

type directive struct {
	rules  map[string]bool
	reason string
	used   bool
}

var inlineRe = regexp.MustCompile(`#\s*wfguard:\s*ignore\[([^\]]*)\](.*)$`)

// inlineIgnores scans source lines for `# wfguard: ignore[rule-a,rule-b] reason`.
// A directive without a reason is rejected (warning) so suppressions stay auditable.
func inlineIgnores(repo *workflow.Repo) (map[inlineKey]*directive, []Warning) {
	out := map[inlineKey]*directive{}
	var warns []Warning
	if repo == nil {
		return out, nil
	}
	for _, wf := range repo.All() {
		for i, line := range wf.Lines {
			m := inlineRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			reason := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(m[2]), "-—:"))
			if reason == "" {
				warns = append(warns, Warning{File: wf.Path, Line: i + 1, Msg: "wfguard ignore comment needs a reason, e.g. `# wfguard: ignore[rule] reviewed: input is validated`; not applied"})
				continue
			}
			d := &directive{rules: map[string]bool{}, reason: reason}
			wildcard := false
			for _, r := range strings.Split(m[1], ",") {
				if r = strings.TrimSpace(r); r == "*" {
					wildcard = true
				} else if r != "" {
					d.rules[r] = true
				}
			}
			if wildcard {
				// A blanket inline ignore hides findings nobody has reviewed,
				// including ones from rules added later. Name the rules, or
				// use a path-scoped ignore in .wfguard.yml.
				warns = append(warns, Warning{File: wf.Path, Line: i + 1, Msg: "wfguard ignore[*] is not allowed inline; list the rule IDs instead (the * is ignored)"})
			}
			if len(d.rules) == 0 {
				continue
			}
			out[inlineKey{wf.Path, i + 1}] = d
		}
	}
	return out, warns
}

// ---- baseline ----------------------------------------------------------------

// Baseline records accepted findings by fingerprint so CI only fails on new ones.
type Baseline struct {
	Version   int             `json:"version"`
	Generated string          `json:"generated"`
	Findings  []BaselineEntry `json:"findings"`
}

// BaselineEntry is one accepted finding. Rule/File/Message are informational.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	Rule        string `json:"rule"`
	File        string `json:"file"`
	Message     string `json:"message"`
}

// NewBaseline builds a baseline from findings (suppressed ones excluded).
func NewBaseline(fs []findings.Finding, now time.Time) *Baseline {
	b := &Baseline{Version: 1, Generated: now.UTC().Format(time.RFC3339)}
	for _, f := range fs {
		if f.Suppressed {
			continue
		}
		b.Findings = append(b.Findings, BaselineEntry{Fingerprint: f.Fingerprint, Rule: f.RuleID, File: f.File, Message: f.Message})
	}
	return b
}

// LoadBaseline reads a baseline file.
func LoadBaseline(p string) (*Baseline, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var bl Baseline
	if err := json.Unmarshal(b, &bl); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return &bl, nil
}

// Write saves the baseline as indented JSON.
func (b *Baseline) Write(p string) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, append(data, '\n'), 0o644)
}

// Apply suppresses findings present in the baseline and returns how many
// baseline entries no longer match anything (fixed findings).
func (b *Baseline) Apply(fs []findings.Finding) (stale int) {
	set := map[string]bool{}
	for _, e := range b.Findings {
		set[e.Fingerprint] = true
	}
	hit := map[string]bool{}
	for i := range fs {
		if set[fs[i].Fingerprint] {
			hit[fs[i].Fingerprint] = true
			if !fs[i].Suppressed {
				fs[i].Suppressed, fs[i].SuppressedReason = true, "baseline"
			}
		}
	}
	return len(set) - len(hit)
}
