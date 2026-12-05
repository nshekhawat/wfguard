package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

func TestLoadAndValidate(t *testing.T) {
	dir := t.TempDir()
	if c, err := Load("", dir); err != nil || c.Path != "" {
		t.Fatalf("missing config should be empty: %v", err)
	}
	write := func(s string) string {
		p := filepath.Join(dir, ".wfguard.yml")
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("min-severity: medium\nrules:\n  unpinned-action:\n    disabled: true\n    severity: high\n")
	c, err := Load("", dir)
	if err != nil || c.MinSeverity != "medium" || !c.RuleDisabled("unpinned-action") {
		t.Fatalf("load: %v %+v", err, c)
	}
	for _, bad := range []string{
		"ignore:\n  - rule: x\n",                                 // no reason
		"ignore:\n  - rule: x\n    reason: y\n    until: soon\n", // bad date
		"min-severity: extreme\n",
		"unknown-key: 1\n",
	} {
		write(bad)
		if _, err := Load("", dir); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestSuppress(t *testing.T) {
	src := "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      # wfguard: ignore[rule-a] reviewed, input is constant\n      - run: one\n      - run: two # wfguard: ignore[rule-b]\n      - run: three # wfguard: ignore[rule-c] ok\n"
	wf, err := workflow.Parse("w.yml", []byte(src), workflow.KindWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	repo := &workflow.Repo{Workflows: []*workflow.Workflow{wf}}
	fs := []findings.Finding{
		{RuleID: "rule-a", File: "w.yml", Line: 7},
		{RuleID: "rule-b", File: "w.yml", Line: 8}, // reason missing -> not applied
		{RuleID: "rule-x", File: "w.yml", Line: 1},
		{RuleID: "rule-y", File: "other.yml", Line: 3},
		{RuleID: "rule-z", File: "w.yml", Line: 2},
	}
	c := &Config{Ignore: []Ignore{
		{Rule: "rule-x", Reason: "accepted", Paths: []string{"w.yml"}},
		{Rule: "rule-y", Reason: "accepted", Paths: []string{"w.yml"}}, // path doesn't match
		{Rule: "rule-z", Reason: "old", Until: "2020-01-01"},           // expired
	}}
	warns := c.Suppress(fs, repo, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), true)
	want := []bool{true, false, true, false, false}
	for i, w := range want {
		if fs[i].Suppressed != w {
			t.Errorf("finding %d (%s) suppressed=%v want %v", i, fs[i].RuleID, fs[i].Suppressed, w)
		}
	}
	joined := ""
	for _, w := range warns {
		joined += w.String() + "\n"
	}
	for _, s := range []string{"needs a reason", "expired", "unused wfguard ignore"} {
		if !strings.Contains(joined, s) {
			t.Errorf("warnings missing %q:\n%s", s, joined)
		}
	}
}

func TestBaselineRoundTrip(t *testing.T) {
	fs := []findings.Finding{{RuleID: "a", Fingerprint: "f1"}, {RuleID: "b", Fingerprint: "f2"}}
	p := filepath.Join(t.TempDir(), "b.json")
	if err := NewBaseline(fs, time.Now()).Write(p); err != nil {
		t.Fatal(err)
	}
	bl, err := LoadBaseline(p)
	if err != nil {
		t.Fatal(err)
	}
	next := []findings.Finding{{RuleID: "a", Fingerprint: "f1"}, {RuleID: "c", Fingerprint: "f3"}}
	if stale := bl.Apply(next); stale != 1 {
		t.Errorf("stale = %d, want 1", stale)
	}
	if !next[0].Suppressed || next[1].Suppressed {
		t.Errorf("baseline application wrong: %+v", next)
	}
}

// Remote and org scans pass an empty root: a policy file in the working
// directory must not be picked up implicitly.
func TestLoadIgnoresWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".wfguard.yml"), []byte("trusted-orgs: [evil]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	c, err := Load("", "")
	if err != nil || c.Path != "" || len(c.TrustedOrgs) != 0 {
		t.Fatalf("cwd config was loaded: %+v %v", c, err)
	}
}

func TestInlineWildcardAndUntrustedComments(t *testing.T) {
	src := "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: one # wfguard: ignore[*] trust me\n      - run: two # wfguard: ignore[*,rule-b] reviewed\n"
	wf, err := workflow.Parse("w.yml", []byte(src), workflow.KindWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	repo := &workflow.Repo{Workflows: []*workflow.Workflow{wf}}
	fs := []findings.Finding{
		{RuleID: "rule-a", File: "w.yml", Line: 6},
		{RuleID: "rule-a", File: "w.yml", Line: 7},
		{RuleID: "rule-b", File: "w.yml", Line: 7},
	}
	warns := (&Config{}).Suppress(fs, repo, time.Now(), true)
	if fs[0].Suppressed || fs[1].Suppressed || !fs[2].Suppressed {
		t.Errorf("only the named rule should be suppressed: %+v", fs)
	}
	if len(warns) != 2 || !strings.Contains(warns[0].Msg, "not allowed inline") {
		t.Errorf("want two wildcard warnings, got %v", warns)
	}

	fs[2].Suppressed = false
	if warns := (&Config{}).Suppress(fs, repo, time.Now(), false); fs[2].Suppressed || len(warns) != 0 {
		t.Errorf("inline comments must be ignored when untrusted: %+v %v", fs, warns)
	}
}
