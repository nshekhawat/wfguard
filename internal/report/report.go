// Package report renders scan results: terminal, Markdown, JSON, SARIF 2.1.0
// and a self-contained HTML report.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/inventory"
	"github.com/nshekhawat/wfguard/v2/internal/posture"
	"github.com/nshekhawat/wfguard/v2/internal/rules"
)

// Tool metadata baked into machine-readable outputs.
const (
	ToolName = "wfguard"
	ToolURI  = "https://github.com/nshekhawat/wfguard"
	DocsURI  = ToolURI + "/blob/main/docs/rules.md"
)

// Version is set by main from build info.
var Version = "dev"

// Result is everything a renderer needs.
type Result struct {
	Target string // repo path, owner/repo, or org
	Repos  int
	Files  int
	// All contains every finding, including suppressed and below-threshold ones.
	All []findings.Finding
	// Visible are the findings that pass thresholds and are not suppressed.
	Visible []findings.Finding

	MinSeverity   findings.Severity
	MinConfidence findings.Confidence
	FailOn        findings.Severity
	Failed        bool
	Online        bool
	Warnings      []string
	// Inventory is attached to JSON/HTML output when available.
	Inventory *inventory.Inventory
	// Posture holds settings checks (when --posture is used).
	Posture []posture.Check
	// SARIFIncludeSuppressed adds suppressed findings to SARIF output as
	// results carrying a `suppressions` entry. Off by default: GitHub code
	// scanning ignores SARIF suppressions and would open alerts for them.
	SARIFIncludeSuppressed bool
}

// Suppressed counts suppressed findings.
func (r *Result) Suppressed() int {
	n := 0
	for _, f := range r.All {
		if f.Suppressed {
			n++
		}
	}
	return n
}

// Hidden counts unsuppressed findings below thresholds.
func (r *Result) Hidden() int {
	return len(r.All) - r.Suppressed() - len(r.Visible)
}

// Counts returns visible findings per severity.
func Counts(fs []findings.Finding) map[findings.Severity]int {
	out := map[findings.Severity]int{}
	for _, f := range fs {
		out[f.Severity]++
	}
	return out
}

// Formats lists supported output formats.
var Formats = []string{"terminal", "markdown", "json", "sarif", "html", "github"}

// Extension returns the file extension for a format.
func Extension(format string) string {
	switch format {
	case "markdown":
		return ".md"
	case "terminal", "github":
		return ".txt"
	}
	return "." + format
}

// Write renders r in format to w.
func Write(w io.Writer, format string, r *Result, color bool) error {
	switch format {
	case "terminal":
		return WriteTerminal(w, r, TerminalOptions{Color: color})
	case "markdown", "md":
		return WriteMarkdown(w, r)
	case "json":
		return WriteJSON(w, r)
	case "sarif":
		return WriteSARIF(w, r)
	case "html":
		return WriteHTML(w, r)
	case "github":
		return WriteGitHub(w, r)
	}
	return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, "|"))
}

// ---- GitHub Actions annotations ---------------------------------------------

// WriteGitHub emits one workflow command per visible finding, so findings
// appear as annotations on the pull request diff when wfguard runs in a
// workflow: critical/high as errors, medium as warnings, the rest as notices.
func WriteGitHub(w io.Writer, r *Result) error {
	for _, warn := range r.Warnings {
		if _, err := fmt.Fprintf(w, "::warning title=wfguard::%s\n", ghData(warn)); err != nil {
			return err
		}
	}
	for _, f := range r.Visible {
		level := "notice"
		switch f.Severity {
		case findings.Critical, findings.High:
			level = "error"
		case findings.Medium:
			level = "warning"
		}
		props := []string{"file=" + ghProp(f.File)}
		if f.Line > 0 {
			props = append(props, fmt.Sprintf("line=%d", f.Line))
		}
		if f.Column > 0 {
			props = append(props, fmt.Sprintf("col=%d", f.Column))
		}
		props = append(props, "title="+ghProp(fmt.Sprintf("%s (%s): %s", f.RuleID, f.Severity, f.Title)))
		msg := f.Message
		if f.Fix != "" {
			msg += "\nFix: " + f.Fix
		}
		if _, err := fmt.Fprintf(w, "::%s %s::%s\n", level, strings.Join(props, ","), ghData(msg)); err != nil {
			return err
		}
	}
	return nil
}

func ghData(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

func ghProp(s string) string {
	return strings.NewReplacer(":", "%3A", ",", "%2C").Replace(ghData(s))
}

// ---- JSON ---------------------------------------------------------------------

type jsonReport struct {
	Schema    string               `json:"schema"`
	Tool      map[string]string    `json:"tool"`
	Target    string               `json:"target"`
	Summary   map[string]any       `json:"summary"`
	Findings  []findings.Finding   `json:"findings"`
	Hidden    []findings.Finding   `json:"suppressed_or_hidden,omitempty"`
	Warnings  []string             `json:"warnings,omitempty"`
	Inventory *inventory.Inventory `json:"inventory,omitempty"`
	Posture   []posture.Check      `json:"posture,omitempty"`
}

// WriteJSON renders a stable JSON document (schema "wfguard/report/v1").
func WriteJSON(w io.Writer, r *Result) error {
	counts := map[string]int{}
	for s, n := range Counts(r.Visible) {
		counts[string(s)] = n
	}
	visible := map[string]bool{}
	for _, f := range r.Visible {
		visible[f.Fingerprint] = true
	}
	var hidden []findings.Finding
	for _, f := range r.All {
		if !visible[f.Fingerprint] {
			hidden = append(hidden, f)
		}
	}
	out := jsonReport{
		Schema: "wfguard/report/v1",
		Tool:   map[string]string{"name": ToolName, "version": Version, "uri": ToolURI},
		Target: r.Target,
		Summary: map[string]any{
			"repositories": r.Repos, "files": r.Files, "findings": len(r.Visible),
			"by_severity": counts, "suppressed": r.Suppressed(), "below_threshold": r.Hidden(),
			"min_severity": r.MinSeverity, "min_confidence": r.MinConfidence,
			"fail_on": r.FailOn, "failed": r.Failed, "online": r.Online,
		},
		Findings:  nonNil(r.Visible),
		Hidden:    hidden,
		Warnings:  r.Warnings,
		Inventory: r.Inventory,
		Posture:   r.Posture,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func nonNil(fs []findings.Finding) []findings.Finding {
	if fs == nil {
		return []findings.Finding{}
	}
	return fs
}

// ---- Markdown -----------------------------------------------------------------

// WriteMarkdown renders a human-readable report suitable for PR comments and
// job summaries.
func WriteMarkdown(w io.Writer, r *Result) error {
	fmt.Fprintf(w, "# wfguard report — %s\n\n", r.Target)
	fmt.Fprintf(w, "| | |\n|---|---|\n")
	if r.Repos > 1 {
		fmt.Fprintf(w, "| Repositories | %d |\n", r.Repos)
	}
	fmt.Fprintf(w, "| Files scanned | %d |\n", r.Files)
	fmt.Fprintf(w, "| Findings | %d |\n", len(r.Visible))
	c := Counts(r.Visible)
	for _, s := range findings.Severities {
		if c[s] > 0 {
			fmt.Fprintf(w, "| %s | %d |\n", titleCase(string(s)), c[s])
		}
	}
	fmt.Fprintf(w, "| Suppressed | %d |\n| Below threshold (%s/%s) | %d |\n\n", r.Suppressed(), r.MinSeverity, r.MinConfidence, r.Hidden())
	if len(r.Visible) == 0 {
		fmt.Fprintln(w, "No findings at or above the threshold. ✅")
		return nil
	}
	for _, sev := range findings.Severities {
		var bucket []findings.Finding
		for _, f := range r.Visible {
			if f.Severity == sev {
				bucket = append(bucket, f)
			}
		}
		if len(bucket) == 0 {
			continue
		}
		fmt.Fprintf(w, "## %s (%d)\n\n", titleCase(string(sev)), len(bucket))
		for _, f := range bucket {
			loc := f.Location()
			if f.Repo != "" {
				loc = f.Repo + ": " + loc
			}
			fmt.Fprintf(w, "### [%s](%s#%s) — `%s`\n\n", f.RuleID, DocsURI, f.RuleID, loc)
			fmt.Fprintf(w, "%s\n\n", f.Message)
			meta := []string{"confidence: " + string(f.Confidence)}
			if f.Job != "" {
				meta = append(meta, "job: `"+f.Job+"`")
			}
			if f.Step != "" {
				meta = append(meta, f.Step)
			}
			if f.Source != "rules" {
				meta = append(meta, "source: "+f.Source)
			}
			fmt.Fprintf(w, "<sub>%s</sub>\n\n", strings.Join(meta, " · "))
			if ev := strings.TrimSpace(f.Evidence); ev != "" {
				fmt.Fprintf(w, "```yaml\n%s\n```\n\n", ev)
			}
			if f.Fix != "" {
				fmt.Fprintf(w, "**Fix:** %s\n\n", f.Fix)
			}
		}
	}
	return nil
}

// ---- SARIF --------------------------------------------------------------------

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool              sarifTool     `json:"tool"`
	Results           []sarifResult `json:"results"`
	Invocations       []sarifInvoke `json:"invocations,omitempty"`
	AutomationDetails *struct {
		ID string `json:"id"`
	} `json:"automationDetails,omitempty"`
}

// sarifInvoke carries scan warnings (unparsed files, failed online checks)
// as tool execution notifications, so a partial scan is visible to consumers.
type sarifInvoke struct {
	ExecutionSuccessful bool          `json:"executionSuccessful"`
	Notifications       []sarifNotice `json:"toolExecutionNotifications"`
}

type sarifNotice struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	InformationURI  string      `json:"informationUri"`
	Version         string      `json:"version"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	Rules           []sarifRule `json:"rules"`
}

type sarifText struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown,omitempty"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifText      `json:"help"`
	HelpURI              string         `json:"helpUri"`
	DefaultConfiguration map[string]any `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifResult struct {
	RuleID              string              `json:"ruleId"`
	RuleIndex           int                 `json:"ruleIndex"`
	Level               string              `json:"level"`
	Message             sarifText           `json:"message"`
	Locations           []sarifLocation     `json:"locations"`
	PartialFingerprints map[string]string   `json:"partialFingerprints"`
	Suppressions        []map[string]string `json:"suppressions,omitempty"`
	Properties          map[string]any      `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region *struct {
			StartLine   int `json:"startLine"`
			StartColumn int `json:"startColumn,omitempty"`
		} `json:"region,omitempty"`
	} `json:"physicalLocation"`
}

// WriteSARIF renders SARIF 2.1.0 for GitHub code scanning. Visible findings
// become results. Suppressed findings are left out unless
// r.SARIFIncludeSuppressed is set, in which case they carry a SARIF
// `suppressions` entry: GitHub code scanning does not read that property,
// so including them there would open alerts for accepted risks.
func WriteSARIF(w io.Writer, r *Result) error {
	var fs []findings.Finding
	fs = append(fs, r.Visible...)
	if r.SARIFIncludeSuppressed {
		for _, f := range r.All {
			if f.Suppressed {
				fs = append(fs, f)
			}
		}
	}

	ids := map[string]bool{}
	for _, f := range fs {
		ids[f.RuleID] = true
	}
	var ruleIDs []string
	for id := range ids {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	index := map[string]int{}
	var srules []sarifRule
	for i, id := range ruleIDs {
		index[id] = i
		srules = append(srules, sarifRuleFor(id))
	}

	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name: ToolName, InformationURI: ToolURI, Version: Version, SemanticVersion: strings.TrimPrefix(Version, "v"), Rules: nonNilRules(srules),
		}},
		Results: []sarifResult{},
	}
	for _, f := range fs {
		res := sarifResult{
			RuleID:              f.RuleID,
			RuleIndex:           index[f.RuleID],
			Level:               level(f.Severity),
			Message:             sarifText{Text: resultMessage(f)},
			PartialFingerprints: map[string]string{"wfguardFingerprint/v1": f.Fingerprint},
			Properties: map[string]any{
				"severity": f.Severity, "confidence": f.Confidence, "source": f.Source,
			},
		}
		if f.Repo != "" {
			res.Properties["repository"] = f.Repo
		}
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = f.File
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &struct {
				StartLine   int `json:"startLine"`
				StartColumn int `json:"startColumn,omitempty"`
			}{f.Line, f.Column}
		}
		res.Locations = []sarifLocation{loc}
		if f.Suppressed {
			kind := "external"
			if strings.HasPrefix(f.SuppressedReason, "inline") {
				kind = "inSource"
			}
			res.Suppressions = []map[string]string{{"kind": kind, "justification": f.SuppressedReason}}
		}
		run.Results = append(run.Results, res)
	}
	if len(r.Warnings) > 0 {
		inv := sarifInvoke{ExecutionSuccessful: true}
		for _, w := range r.Warnings {
			inv.Notifications = append(inv.Notifications, sarifNotice{Level: "warning", Message: sarifText{Text: w}})
		}
		run.Invocations = []sarifInvoke{inv}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

func nonNilRules(r []sarifRule) []sarifRule {
	if r == nil {
		return []sarifRule{}
	}
	return r
}

func sarifRuleFor(id string) sarifRule {
	r := rules.ByID(id)
	if r == nil { // e.g. LLM-only kinds
		return sarifRule{
			ID: id, Name: toCamel(id),
			ShortDescription:     sarifText{Text: id},
			FullDescription:      sarifText{Text: "Finding reported by the wfguard LLM pass."},
			Help:                 sarifText{Text: "See the finding message for remediation."},
			HelpURI:              DocsURI,
			DefaultConfiguration: map[string]any{"level": "warning"},
			Properties:           map[string]any{"tags": []string{"security"}},
		}
	}
	m := r.Meta()
	tags := []string{"security", "github-actions", string(m.Category)}
	for _, c := range m.CWE {
		tags = append(tags, "external/cwe/"+strings.ToLower(c))
	}
	help := RuleHelpMarkdown(m)
	precision := map[findings.Confidence]string{findings.ConfHigh: "high", findings.ConfMedium: "medium", findings.ConfLow: "low"}[m.Confidence]
	return sarifRule{
		ID: m.ID, Name: toCamel(m.ID),
		ShortDescription:     sarifText{Text: m.Title},
		FullDescription:      sarifText{Text: m.Summary},
		Help:                 sarifText{Text: m.Description + "\n\nRemediation: " + m.Remediation, Markdown: help},
		HelpURI:              DocsURI + "#" + m.ID,
		DefaultConfiguration: map[string]any{"level": level(m.Severity)},
		Properties: map[string]any{
			"tags": tags, "precision": precision, "security-severity": m.Severity.SecurityScore(),
			"problem.severity": level(m.Severity),
		},
	}
}

// RuleHelpMarkdown renders a rule's documentation as Markdown.
func RuleHelpMarkdown(m rules.Meta) string {
	var b strings.Builder
	fmt.Fprintf(&b, "**%s** — default severity `%s`, confidence `%s`.\n\n", m.Title, m.Severity, m.Confidence)
	fmt.Fprintf(&b, "%s\n\n### Why it matters\n\n%s\n\n### Remediation\n\n%s\n", m.Summary, m.Description, m.Remediation)
	var extra []string
	if len(m.CWE) > 0 {
		extra = append(extra, "CWE: "+strings.Join(m.CWE, ", "))
	}
	if m.Scorecard != "" {
		extra = append(extra, "OpenSSF Scorecard: "+m.Scorecard)
	}
	if m.Online {
		extra = append(extra, "requires online mode (GitHub API)")
	}
	if m.AutoFix {
		extra = append(extra, "fixable with `wfguard fix`")
	}
	if len(extra) > 0 {
		fmt.Fprintf(&b, "\n%s\n", strings.Join(extra, " · "))
	}
	if len(m.References) > 0 {
		b.WriteString("\n### References\n\n")
		for _, r := range m.References {
			fmt.Fprintf(&b, "- <%s>\n", r)
		}
	}
	return b.String()
}

func level(s findings.Severity) string {
	switch s {
	case findings.Critical, findings.High:
		return "error"
	case findings.Medium:
		return "warning"
	}
	return "note"
}

func resultMessage(f findings.Finding) string {
	msg := f.Message
	if f.Fix != "" {
		msg += "\n\nFix: " + f.Fix
	}
	return msg
}

func toCamel(s string) string {
	parts := strings.Split(s, "-")
	for i, p := range parts {
		if p != "" {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, "")
}

func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
