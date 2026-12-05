package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func scanFlagsFor(format string) *scanFlags {
	return &scanFlags{format: format, offline: true, concurrency: 1}
}

func TestScanVulnerableFixtureFails(t *testing.T) {
	var out bytes.Buffer
	err := runScan(context.Background(), &out, "../../testdata/vuln", scanFlagsFor("json"))
	if !errors.Is(err, errFindings) {
		t.Fatalf("want errFindings, got %v", err)
	}
	var doc struct {
		Findings []struct {
			RuleID   string `json:"rule_id"`
			Severity string `json:"severity"`
			Line     int    `json:"line"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	rules := map[string]bool{}
	for _, f := range doc.Findings {
		rules[f.RuleID] = true
		if f.Line == 0 {
			t.Errorf("%s has no line", f.RuleID)
		}
	}
	for _, want := range []string{"untrusted-checkout", "expression-injection", "compromised-action", "secrets-exposure", "self-hosted-runner"} {
		if !rules[want] {
			t.Errorf("missing %s in %v", want, rules)
		}
	}
}

func TestScanCleanFixturePasses(t *testing.T) {
	var out bytes.Buffer
	f := scanFlagsFor("markdown")
	if err := runScan(context.Background(), &out, "../../testdata/clean", f); err != nil {
		t.Fatalf("clean fixture: %v\n%s", err, out.String())
	}
}

func TestFailOnNoneAndThresholds(t *testing.T) {
	var out bytes.Buffer
	f := scanFlagsFor("json")
	f.failOn = "none"
	if err := runScan(context.Background(), &out, "../../testdata/vuln", f); err != nil {
		t.Fatalf("fail-on none: %v", err)
	}
	f = scanFlagsFor("json")
	f.minSeverity = "bogus"
	if err := runScan(context.Background(), &out, "../../testdata/vuln", f); err == nil || errors.Is(err, errFindings) {
		t.Fatalf("bad severity should be a usage error, got %v", err)
	}
}

func TestBaselineFlow(t *testing.T) {
	dir := t.TempDir()
	bl := filepath.Join(dir, "baseline.json")
	var out bytes.Buffer
	f := scanFlagsFor("json")
	f.writeBaseline = bl
	if err := runScan(context.Background(), &out, "../../testdata/vuln", f); err != nil {
		t.Fatalf("write baseline: %v", err)
	}
	f = scanFlagsFor("json")
	f.baseline = bl
	out.Reset()
	if err := runScan(context.Background(), &out, "../../testdata/vuln", f); err != nil {
		t.Fatalf("baselined scan should pass: %v\n%s", err, out.String())
	}
}

func TestMultipleFormatsNeedOutput(t *testing.T) {
	if _, err := parseFormats("json,sarif", "", &bytes.Buffer{}); err == nil {
		t.Fatal("expected error")
	}
	dir := t.TempDir()
	f := scanFlagsFor("sarif,json,html")
	f.output = filepath.Join(dir, "r")
	f.failOn = "none"
	if err := runScan(context.Background(), &bytes.Buffer{}, "../../testdata/vuln", f); err != nil {
		t.Fatal(err)
	}
	for _, ext := range []string{".sarif", ".json", ".html"} {
		if _, err := os.Stat(f.output + ext); err != nil {
			t.Errorf("missing %s", ext)
		}
	}
	if got, _ := parseFormats("", "x.sarif", &bytes.Buffer{}); got[0] != "sarif" {
		t.Errorf("format from extension = %v", got)
	}
}

func TestUnknownRuleAndTarget(t *testing.T) {
	f := scanFlagsFor("json")
	f.only = "no-such-rule"
	if err := runScan(context.Background(), &bytes.Buffer{}, "../../testdata/vuln", f); err == nil || !strings.Contains(err.Error(), "unknown rule") {
		t.Fatalf("got %v", err)
	}
	if err := runScan(context.Background(), &bytes.Buffer{}, "/no/such/dir", scanFlagsFor("json")); err == nil {
		t.Fatal("expected error for bad target")
	}
}

func TestFixDryRunPrintsDiff(t *testing.T) {
	dir := t.TempDir()
	wfDir := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := "on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n"
	if err := os.WriteFile(filepath.Join(wfDir, "t.yml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runFix(context.Background(), &out, dir, &fixFlags{minSeverity: "medium", offline: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "+          ISSUE_TITLE: ${{ github.event.issue.title }}") {
		t.Fatalf("diff:\n%s", out.String())
	}
	if err := runFix(context.Background(), &out, dir, &fixFlags{minSeverity: "medium", offline: true, write: true}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(wfDir, "t.yml"))
	if !strings.Contains(string(b), `echo "${ISSUE_TITLE}"`) {
		t.Fatalf("not written:\n%s", b)
	}
}

func TestRulesMarkdownCoversAllRules(t *testing.T) {
	var b bytes.Buffer
	if err := RulesMarkdown(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Count(b.String(), "\n## ") < 27 {
		t.Errorf("rules doc incomplete")
	}
}

// A workflow that cannot be parsed was not scanned; that must not look like
// a clean result.
func TestUnparsableWorkflowIsAnError(t *testing.T) {
	dir := t.TempDir()
	wfDir := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "broken.yml"), []byte("on: pull_request_target\njobs:\n  a:\n\truns-on: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := runScan(context.Background(), &out, dir, scanFlagsFor("github"))
	if err == nil || errors.Is(err, errFindings) || !strings.Contains(err.Error(), "could not be parsed") {
		t.Fatalf("want a parse error, got %v", err)
	}
	if !strings.Contains(out.String(), "::warning title=wfguard::parse error") {
		t.Errorf("warning not emitted as an annotation:\n%s", out.String())
	}
	f := scanFlagsFor("github")
	f.failOn = "none"
	if err := runScan(context.Background(), &out, dir, f); err != nil {
		t.Fatalf("--fail-on none should tolerate parse errors, got %v", err)
	}
}

func TestEnvFileArg(t *testing.T) {
	t.Setenv("WFGUARD_ENV_FILE", "")
	for args, want := range map[string]string{
		"scan .":                  "",
		"--env-file x.env scan .": "x.env",
		"scan --env-file=y.env .": "y.env",
		"scan . -- --env-file z":  "",
	} {
		if got := envFileArg(strings.Fields(args)); got != want {
			t.Errorf("envFileArg(%q) = %q, want %q", args, got, want)
		}
	}
}
