package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/inventory"
	"github.com/nshekhawat/wfguard/v2/internal/posture"
)

func sample() *Result {
	vis := findings.Finding{
		RuleID: "untrusted-checkout", Title: "t", Severity: findings.Critical, Confidence: findings.ConfHigh,
		File: ".github/workflows/a.yml", Line: 12, Column: 9, Job: "build", Step: "step 1",
		Message: "Checks out <PR> code", Evidence: "ref: x", Fix: "do y", Source: "rules", Fingerprint: "fp1",
	}
	sup := findings.Finding{
		RuleID: "unpinned-action", Severity: findings.Medium, Confidence: findings.ConfHigh, File: "b.yml", Line: 3,
		Message: "m", Source: "rules", Fingerprint: "fp2", Suppressed: true, SuppressedReason: "inline: reviewed",
	}
	low := findings.Finding{RuleID: "artipacked", Severity: findings.Low, Confidence: findings.ConfHigh, File: "c.yml", Fingerprint: "fp3", Source: "rules"}
	return &Result{
		Target: "repo", Repos: 1, Files: 3,
		All: []findings.Finding{vis, sup, low}, Visible: []findings.Finding{vis},
		MinSeverity: findings.High, MinConfidence: findings.ConfMedium, FailOn: findings.High, Failed: true,
		Inventory: &inventory.Inventory{Repositories: 1, Actions: []inventory.ActionUse{{Action: "actions/checkout", Ref: "v4", Count: 2, Files: []string{"a.yml"}}}},
		Posture:   []posture.Check{{ID: "default-token-read-only", Scope: "o", Title: "x", Status: posture.Fail, Severity: findings.High}},
	}
}

func TestCounts(t *testing.T) {
	r := sample()
	if r.Suppressed() != 1 || r.Hidden() != 1 {
		t.Fatalf("suppressed=%d hidden=%d", r.Suppressed(), r.Hidden())
	}
}

func TestSARIFOmitsSuppressedByDefault(t *testing.T) {
	var b bytes.Buffer
	if err := WriteSARIF(&b, sample()); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if rs := log.Runs[0].Results; len(rs) != 1 || rs[0].RuleID != "untrusted-checkout" {
		t.Fatalf("suppressed finding leaked into default SARIF: %+v", rs)
	}
}

func TestSARIF(t *testing.T) {
	var b bytes.Buffer
	r := sample()
	r.SARIFIncludeSuppressed = true
	if err := WriteSARIF(&b, r); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
						Help       struct {
							Markdown string `json:"markdown"`
						} `json:"help"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID              string            `json:"ruleId"`
				RuleIndex           int               `json:"ruleIndex"`
				Level               string            `json:"level"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Suppressions        []map[string]string
				Locations           []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine, StartColumn int }
					}
				}
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if log.Version != "2.1.0" || len(run.Results) != 2 || len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("shape: %s", b.String())
	}
	r0 := run.Results[0]
	if r0.Level != "error" || r0.PartialFingerprints["wfguardFingerprint/v1"] != "fp1" ||
		r0.Locations[0].PhysicalLocation.Region.StartLine != 12 || r0.Locations[0].PhysicalLocation.Region.StartColumn != 9 {
		t.Errorf("result 0: %+v", r0)
	}
	if run.Tool.Driver.Rules[r0.RuleIndex].ID != r0.RuleID {
		t.Errorf("ruleIndex mismatch")
	}
	if len(run.Results[1].Suppressions) != 1 || run.Results[1].Suppressions[0]["kind"] != "inSource" {
		t.Errorf("suppression not emitted: %+v", run.Results[1])
	}
	for _, r := range run.Tool.Driver.Rules {
		if r.Properties["security-severity"] == nil || !strings.Contains(r.Help.Markdown, "Remediation") {
			t.Errorf("rule %s lacks security-severity/help", r.ID)
		}
		tags, _ := r.Properties["tags"].([]any)
		hasCWE := false
		for _, tg := range tags {
			if strings.HasPrefix(tg.(string), "external/cwe/") {
				hasCWE = true
			}
		}
		if !hasCWE {
			t.Errorf("rule %s has no CWE tag", r.ID)
		}
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	if err := WriteJSON(&b, sample()); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["schema"] != "wfguard/report/v1" || len(doc["findings"].([]any)) != 1 || len(doc["suppressed_or_hidden"].([]any)) != 2 {
		t.Errorf("json: %s", b.String())
	}
	if doc["inventory"] == nil || doc["posture"] == nil {
		t.Errorf("inventory/posture missing")
	}
}

func TestMarkdownTerminalHTML(t *testing.T) {
	r := sample()
	var md, term, html bytes.Buffer
	if err := WriteMarkdown(&md, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md.String(), "untrusted-checkout") || !strings.Contains(md.String(), "`.github/workflows/a.yml:12`") {
		t.Errorf("markdown:\n%s", md.String())
	}
	if err := WriteTerminal(&term, r, TerminalOptions{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(term.String(), "\x1b[") || !strings.Contains(term.String(), "failing") {
		t.Errorf("terminal:\n%s", term.String())
	}
	if err := WriteHTML(&html, r); err != nil {
		t.Fatal(err)
	}
	h := html.String()
	if !strings.Contains(h, "Checks out &lt;PR&gt; code") || !strings.Contains(h, "Settings posture") || !strings.Contains(h, "actions/checkout@v4") {
		t.Errorf("html missing content or not escaped")
	}
}

func TestGitHubAnnotations(t *testing.T) {
	r := sample()
	r.Visible[0].Message = "line1\nhas 100% risk"
	var b bytes.Buffer
	if err := WriteGitHub(&b, r); err != nil {
		t.Fatal(err)
	}
	want := "::error file=.github/workflows/a.yml,line=12,col=9,title=untrusted-checkout (critical)%3A t::line1%0Ahas 100%25 risk%0AFix: do y\n"
	if b.String() != want {
		t.Errorf("got  %q\nwant %q", b.String(), want)
	}
}
