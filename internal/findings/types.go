// Package findings defines the audit finding type, severity/confidence
// scales, stable fingerprints and a deduplicating accumulator.
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Severity is the impact of a finding if exploited.
type Severity string

const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

// Severities lists all severities, most severe first.
var Severities = []Severity{Critical, High, Medium, Low, Info}

// Order returns the sort weight (higher = more severe).
func (s Severity) Order() int {
	switch s {
	case Critical:
		return 5
	case High:
		return 4
	case Medium:
		return 3
	case Low:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Lower returns the next severity down (Info stays Info).
func (s Severity) Lower() Severity {
	switch s {
	case Critical:
		return High
	case High:
		return Medium
	case Medium:
		return Low
	}
	return Info
}

// SecurityScore maps severity to GitHub code scanning's security-severity
// (CVSS-like 0.0-10.0) property.
func (s Severity) SecurityScore() string {
	switch s {
	case Critical:
		return "9.5"
	case High:
		return "8.0"
	case Medium:
		return "5.5"
	case Low:
		return "3.0"
	}
	return "1.0"
}

// ParseSeverity normalizes a string into a Severity.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return Info, nil
	case "critical":
		return Critical, nil
	case "high":
		return High, nil
	case "medium":
		return Medium, nil
	case "low":
		return Low, nil
	}
	return "", fmt.Errorf("unknown severity %q (want critical|high|medium|low|info)", s)
}

// Confidence is how sure wfguard is that the finding is a true positive.
type Confidence string

const (
	ConfLow    Confidence = "low"
	ConfMedium Confidence = "medium"
	ConfHigh   Confidence = "high"
)

// Order returns the sort weight (higher = more confident).
func (c Confidence) Order() int {
	switch c {
	case ConfHigh:
		return 3
	case ConfMedium:
		return 2
	case ConfLow:
		return 1
	}
	return 0
}

// ParseConfidence normalizes a string into a Confidence.
func ParseConfidence(s string) (Confidence, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "low":
		return ConfLow, nil
	case "medium":
		return ConfMedium, nil
	case "high":
		return ConfHigh, nil
	}
	return "", fmt.Errorf("unknown confidence %q (want high|medium|low)", s)
}

// Finding is one issue detected by wfguard.
type Finding struct {
	// RuleID is the stable rule identifier, e.g. "untrusted-checkout".
	RuleID     string     `json:"rule_id"`
	Title      string     `json:"title"`
	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence"`

	// File is the repo-relative path; Line/Column are 1-based (0 = unknown).
	File   string `json:"file"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
	// Job and Step identify the location logically ("" when not applicable).
	Job  string `json:"job,omitempty"`
	Step string `json:"step,omitempty"`

	// Message explains what is wrong in this specific instance.
	Message string `json:"message"`
	// Evidence is a short excerpt (YAML/code) showing the issue.
	Evidence string `json:"evidence,omitempty"`
	// Fix is concrete, actionable remediation for this instance.
	Fix string `json:"fix,omitempty"`

	// Source is "rules" (deterministic), "online" (needs GitHub API data)
	// or "llm" (agent pass).
	Source string `json:"source"`
	// Repo is set for multi-repo (org) scans.
	Repo string `json:"repo,omitempty"`

	// Fingerprint is a line-independent identity used for baselines and
	// SARIF partialFingerprints. Filled in by Accumulator.Add if empty.
	Fingerprint string `json:"fingerprint"`

	// Discriminator distinguishes otherwise-identical findings on the same
	// line (e.g. two different untrusted expressions). Part of the fingerprint.
	Discriminator string `json:"-"`
	// StepKey identifies the step for fingerprinting without its position:
	// the step's name or id, or "-" for an unnamed step.
	StepKey string `json:"-"`

	// Suppressed is set (with the reason) when an ignore/baseline matched.
	Suppressed       bool   `json:"suppressed,omitempty"`
	SuppressedReason string `json:"suppressed_reason,omitempty"`
}

// Location renders "file:line" (or just file).
func (f Finding) Location() string {
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	return f.File
}

// Logical renders "file › job › step" for human output.
func (f Finding) Logical() string {
	parts := []string{f.File}
	if f.Job != "" {
		parts = append(parts, f.Job)
	}
	if f.Step != "" {
		parts = append(parts, f.Step)
	}
	return strings.Join(parts, " › ")
}

// ComputeFingerprint derives a stable identity from the rule, repo, file,
// logical location and normalized evidence — deliberately not the line
// number, so unrelated edits above a finding don't churn baselines.
func (f Finding) ComputeFingerprint() string {
	h := sha256.New()
	ev := strings.Join(strings.Fields(f.Evidence), " ")
	// StepKey (the step's name or id) is used instead of the display label,
	// which contains the step's position: inserting an unrelated step must
	// not change the fingerprint of the findings below it.
	step := f.StepKey
	if step == "" {
		step = f.Step
	}
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s", f.RuleID, f.Repo, f.File, f.Job, step, ev, f.Discriminator)
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// Accumulator collects findings and dedups by fingerprint. Safe for
// concurrent use.
type Accumulator struct {
	mu   sync.Mutex
	seen map[string]int
	all  []Finding
	// occ lists, per base fingerprint, the locations already seen, so that
	// identical findings in different places (two copies of the same
	// unnamed step) get distinct, order-stable fingerprints.
	occ map[string][]string
}

// NewAccumulator returns an empty Accumulator.
func NewAccumulator() *Accumulator {
	return &Accumulator{seen: map[string]int{}, occ: map[string][]string{}}
}

// Add stores f unless an identical finding exists. When duplicates differ
// in severity, the more severe one wins. Returns true if f was added.
func (a *Accumulator) Add(f Finding) bool {
	if f.Fingerprint == "" {
		f.Fingerprint = f.ComputeFingerprint()
	}
	if f.Confidence == "" {
		f.Confidence = ConfHigh
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if f.StepKey != "" { // computed by the engine: disambiguate by occurrence
		base, loc := f.Fingerprint, fmt.Sprintf("%d:%d", f.Line, f.Column)
		n := -1
		for i, l := range a.occ[base] {
			if l == loc {
				n = i
			}
		}
		if n < 0 {
			n = len(a.occ[base])
			a.occ[base] = append(a.occ[base], loc)
		}
		if n > 0 {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s#%d", base, n)))
			f.Fingerprint = hex.EncodeToString(sum[:])[:32]
		}
	}
	if i, ok := a.seen[f.Fingerprint]; ok {
		if f.Severity.Order() > a.all[i].Severity.Order() {
			a.all[i] = f
		}
		return false
	}
	a.seen[f.Fingerprint] = len(a.all)
	a.all = append(a.all, f)
	return true
}

// All returns a sorted snapshot: severity desc, then file, line, rule.
func (a *Accumulator) All() []Finding {
	a.mu.Lock()
	out := make([]Finding, len(a.all))
	copy(out, a.all)
	a.mu.Unlock()
	Sort(out)
	return out
}

// Len returns the number of unique findings.
func (a *Accumulator) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.all)
}

// Sort orders findings by severity desc, repo, file, line, rule.
func Sort(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity.Order() != b.Severity.Order() {
			return a.Severity.Order() > b.Severity.Order()
		}
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
}

// Filter returns the unsuppressed findings at or above both thresholds.
func Filter(fs []Finding, minSev Severity, minConf Confidence) []Finding {
	out := fs[:0:0]
	for _, f := range fs {
		if f.Suppressed {
			continue
		}
		if f.Severity.Order() >= minSev.Order() && f.Confidence.Order() >= minConf.Order() {
			out = append(out, f)
		}
	}
	return out
}
