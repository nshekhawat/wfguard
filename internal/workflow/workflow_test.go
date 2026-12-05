package workflow

import "testing"

const sample = `name: ci
on:
  pull_request_target:
    types: [opened]
  push:
    branches: [main]
permissions:
  contents: read
env:
  GLOBAL: x
defaults: &d
  FOO: bar
jobs:
  build:
    runs-on: [self-hosted, linux]
    environment:
      name: prod
    env: ${{ fromJSON(inputs.env) }}
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567 # v4.2.1
        with:
          ref: main
      - name: Run
        env:
          <<: *d
          NUM: 1
        run: |
          echo one
          echo "${{ github.head_ref }}"
  call:
    uses: ./.github/workflows/reusable.yml
    secrets: inherit
`

func TestParsePositionsAndShapes(t *testing.T) {
	w, err := Parse(".github/workflows/ci.yml", []byte(sample), KindWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	if !w.On.Has("pull_request_target") || !w.On.Has("push") {
		t.Fatalf("triggers: %v", w.On.Names())
	}
	if got := w.On.Filter("push", "branches"); len(got) != 1 || got[0] != "main" {
		t.Errorf("push branches = %v", got)
	}
	if !w.Permissions.Set || w.Permissions.Scopes["contents"] != "read" {
		t.Errorf("permissions = %+v", w.Permissions)
	}
	if len(w.Jobs) != 2 || w.Jobs[0].ID != "build" || w.Jobs[1].ID != "call" {
		t.Fatalf("jobs order wrong")
	}
	b := w.Job("build")
	if b.Environment != "prod" || b.Env.Expr == "" || len(b.RunsOn) != 2 {
		t.Errorf("job fields: env=%q expr=%q runs-on=%v", b.Environment, b.Env.Expr, b.RunsOn)
	}
	co := b.Steps[0]
	if co.UsesComment != "v4.2.1" || co.UsesPos.Line != 20 || co.With.Value("ref") != "main" {
		t.Errorf("checkout: comment=%q line=%d", co.UsesComment, co.UsesPos.Line)
	}
	run := b.Steps[1]
	if run.Env.Entries.Value("FOO") != "bar" || run.Env.Entries.Value("NUM") != "1" {
		t.Errorf("merge key/numeric env not handled: %+v", run.Env.Entries)
	}
	exprs := Expressions(run.Run)
	if len(exprs) != 1 {
		t.Fatalf("expressions: %v", exprs)
	}
	p := w.PosIn(run.RunNode, exprs[0].Offset)
	if p.Line != 29 || w.Line(p.Line)[p.Col-1:p.Col+2] != "${{" {
		t.Errorf("expression pos = %+v (%q)", p, w.Line(p.Line))
	}
	c := w.Job("call")
	if !c.IsCall() || !c.SecretsInherit {
		t.Errorf("call job: %+v", c)
	}
}

func TestParseAction(t *testing.T) {
	a, err := Parse("act/action.yml", []byte("name: a\ninputs:\n  x: {}\nruns:\n  using: composite\n  steps:\n    - run: echo ${{ inputs.x }}\n      shell: bash\n"), KindAction)
	if err != nil {
		t.Fatal(err)
	}
	if !a.IsAction() || a.ActionUsing != "composite" || len(a.Jobs) != 1 || len(a.Jobs[0].Steps) != 1 {
		t.Fatalf("action not modelled: %+v", a)
	}
	if got := InputRefs(a.Jobs[0].Steps[0].Run); len(got) != 1 || got[0] != "x" {
		t.Errorf("input refs = %v", got)
	}
}

func TestUntrustedContext(t *testing.T) {
	yes := []string{
		"github.event.pull_request.title", "github.head_ref", "github.event['issue']['body']",
		"github.event.commits[0].message", "toJSON(github.event.pull_request)", "github.event.workflow_run.head_branch",
		"format('{0}', github.event.comment.body)",
	}
	no := []string{"github.sha", "github.event.pull_request.number", "github.event.pull_request.head.sha", "secrets.X", "inputs.x"}
	for _, e := range yes {
		if _, ok := UntrustedContext(e); !ok {
			t.Errorf("%s should be untrusted", e)
		}
	}
	for _, e := range no {
		if _, ok := UntrustedContext(e); ok {
			t.Errorf("%s should be trusted", e)
		}
	}
}

func TestActionNameHelpers(t *testing.T) {
	if ActionRepo("Actions/Checkout/sub@v4") != "actions/checkout" || ActionName("./x") != "" || UsesRef("a/b@v1") != "v1" {
		t.Fatal("helpers")
	}
	if !IsSHA("0123456789abcdef0123456789abcdef01234567") || IsSHA("v4") {
		t.Fatal("IsSHA")
	}
}
