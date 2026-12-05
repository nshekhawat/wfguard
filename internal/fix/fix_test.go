package fix_test

import (
	"context"
	"strings"
	"testing"

	"github.com/nshekhawat/wfguard/v2/internal/engine"
	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/fix"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

type fakeResolver struct{}

func (fakeResolver) ResolveRef(_ context.Context, repo, ref string) (string, string, error) {
	return "0123456789abcdef0123456789abcdef01234567", ref + ".2.1", nil
}

func apply(t *testing.T, src string, rules ...string) (string, *fix.Result) {
	t.Helper()
	wf, err := workflow.Parse(".github/workflows/w.yml", []byte(src), workflow.KindWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	repo := &workflow.Repo{Workflows: []*workflow.Workflow{wf}, Files: map[string]bool{}}
	scan := func(r *workflow.Repo) []findings.Finding {
		return engine.Run(context.Background(), r, "", engine.Options{Only: rules})
	}
	res := fix.Apply(context.Background(), repo, scan(repo), fix.Options{Resolver: fakeResolver{}, Verify: scan})
	out := res.After[wf.Path]
	if out != "" {
		// The result must re-scan clean for the targeted rules.
		nwf, err := workflow.Parse(wf.Path, []byte(out), wf.Kind)
		if err != nil {
			t.Fatalf("fixed output does not parse: %v\n%s", err, out)
		}
		for _, f := range scan(&workflow.Repo{Workflows: []*workflow.Workflow{nwf}, Files: map[string]bool{}}) {
			if f.Severity.Order() >= findings.Medium.Order() {
				t.Errorf("finding remains after fix: %s %s\n%s", f.RuleID, f.Message, out)
			}
		}
	}
	return out, res
}

func TestFixExpressionInjection(t *testing.T) {
	src := `on: pull_request_target
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
      - name: multi
        env:
          EXISTING: x
        run: |
          echo "$EXISTING"
          echo "${{ github.event.issue.body }}" "${{ github.head_ref }}"
      - uses: actions/github-script@v7
        with:
          script: console.log("${{ github.event.comment.body }}")
`
	out, res := apply(t, src, "expression-injection")
	for _, want := range []string{
		"      - env:\n          PULL_REQUEST_TITLE: ${{ github.event.pull_request.title }}\n        run: echo \"${PULL_REQUEST_TITLE}\"",
		"          HEAD_REF: ${{ github.head_ref }}\n          ISSUE_BODY: ${{ github.event.issue.body }}\n          EXISTING: x",
		`echo "${ISSUE_BODY}" "${HEAD_REF}"`,
		"console.log(process.env.COMMENT_BODY)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if len(res.Skipped) != 0 {
		t.Errorf("unexpected skips: %+v", res.Skipped)
	}
}

func TestFixSingleQuotedIsSkipped(t *testing.T) {
	src := "on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo '${{ github.event.issue.title }}'\n"
	out, res := apply(t, src, "expression-injection")
	if out != "" || len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0].Reason, "single quotes") {
		t.Fatalf("expected skip, got out=%q skips=%+v", out, res.Skipped)
	}
}

func TestFixPinAndPersistCredentials(t *testing.T) {
	src := `on: push
permissions: {}
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: rando/thing@v1 # old comment
        with:
          token: ${{ secrets.T }}
`
	out, res := apply(t, src, "artipacked", "unpinned-action", "secrets-exposure")
	for _, want := range []string{
		"      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567 # v4.2.1\n        with:\n          persist-credentials: false\n",
		"          persist-credentials: false\n          fetch-depth: 0",
		"      - uses: rando/thing@0123456789abcdef0123456789abcdef01234567 # v1.2.1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Count(out, "rando/thing@0123") != 1 {
		t.Errorf("double pin:\n%s", out)
	}
	_ = res
}

func TestFixPinningNeedsResolver(t *testing.T) {
	wf, _ := workflow.Parse("w.yml", []byte("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: rando/thing@v1\n"), workflow.KindWorkflow)
	repo := &workflow.Repo{Workflows: []*workflow.Workflow{wf}, Files: map[string]bool{}}
	fs := engine.Run(context.Background(), repo, "", engine.Options{Only: []string{"unpinned-action"}})
	res := fix.Apply(context.Background(), repo, fs, fix.Options{})
	if len(res.After) != 0 || len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0].Reason, "online") {
		t.Fatalf("expected skip without resolver: %+v", res)
	}
}

func TestFixPinningDefersToLockfile(t *testing.T) {
	wf, _ := workflow.Parse(".github/workflows/w.yml", []byte("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: rando/thing@v1\n"), workflow.KindWorkflow)
	lock, _ := workflow.ParseLockfile([]byte("workflows: {}\ndependencies: {}\n"))
	repo := &workflow.Repo{Workflows: []*workflow.Workflow{wf}, Files: map[string]bool{workflow.LockfilePath: true}, Lockfile: lock}
	fs := engine.Run(context.Background(), repo, "", engine.Options{Only: []string{"unpinned-action"}})
	res := fix.Apply(context.Background(), repo, fs, fix.Options{Resolver: fakeResolver{}})
	if len(res.After) != 0 || len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0].Reason, "gh actions-lock") {
		t.Fatalf("expected a gh actions-lock skip: %+v", res)
	}
}

const fixHead = "on: issues\npermissions: {}\n"

func TestFixShellAndStringAwareness(t *testing.T) {
	cases := []struct {
		name, src string
		want      string // substring of the output; "" means the fix must be skipped
	}{
		{"unquoted bash gets quotes", fixHead + "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n", `run: echo "${ISSUE_TITLE}"`},
		{"windows runner default shell", fixHead + "jobs:\n  a:\n    runs-on: windows-latest\n    steps:\n      - run: Write-Host \"${{ github.event.issue.title }}\"\n", `Write-Host "${env:ISSUE_TITLE}"`},
		{"workflow default pwsh", fixHead + "defaults:\n  run:\n    shell: pwsh\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: Write-Host \"${{ github.event.issue.title }}\"\n", `Write-Host "${env:ISSUE_TITLE}"`},
		{"python shell skipped", fixHead + "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - shell: python\n        run: print(\"${{ github.event.issue.title }}\")\n", ""},
		{"matrix runner skipped", fixHead + "jobs:\n  a:\n    runs-on: ${{ matrix.os }}\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n", ""},
		{"heredoc skipped", fixHead + "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          cat <<'EOF' > f\n          ${{ github.event.issue.body }}\n          EOF\n", ""},
		{"js whole literal", fixHead + "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: |\n            const t = '${{ github.event.issue.title }}';\n", "const t = process.env.ISSUE_TITLE;"},
		{"js template literal", fixHead + "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: |\n            const t = `hi ${{ github.event.issue.title }}!`;\n", "const t = `hi ${process.env.ISSUE_TITLE}!`;"},
		{"js embedded in string skipped", fixHead + "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/github-script@v7\n        with:\n          script: |\n            const t = \"hi ${{ github.event.issue.title }}\";\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, res := apply(t, c.src, "expression-injection")
			if c.want == "" {
				if out != "" || len(res.Skipped) == 0 {
					t.Fatalf("expected a skip, got:\n%s\nskips=%+v", out, res.Skipped)
				}
				return
			}
			if !strings.Contains(out, c.want) {
				t.Fatalf("missing %q in:\n%s\nskips=%+v", c.want, out, res.Skipped)
			}
		})
	}
}

func TestFixKeepsCRLF(t *testing.T) {
	src := strings.ReplaceAll(fixHead+"jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ${{ github.event.issue.title }}\n", "\n", "\r\n")
	out, _ := apply(t, src, "expression-injection")
	if out == "" || strings.Count(out, "\r\n") != strings.Count(out, "\n") {
		t.Fatalf("CRLF line endings not preserved: %q", out)
	}
}

func TestFixArtipackedSkippedWhenJobPushes(t *testing.T) {
	src := "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n      - run: git push origin HEAD\n"
	out, res := apply(t, src, "artipacked")
	if out != "" || len(res.Skipped) != 1 {
		t.Fatalf("expected skip, got out=%q skips=%+v", out, res.Skipped)
	}
}
