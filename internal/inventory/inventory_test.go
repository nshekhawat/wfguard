package inventory

import (
	"testing"

	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

func TestInventory(t *testing.T) {
	src := `on: [push, pull_request]
jobs:
  a:
    runs-on: [self-hosted, linux]
    container: node:20
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
      - uses: Org/Tool@v1
      - uses: org/tool@v1
        with:
          token: ${{ secrets.NPM_TOKEN }}
      - uses: ./local
      - run: echo "${{ secrets['deploy_key'] }}"
  b:
    uses: org/wf/.github/workflows/x.yml@main
    secrets:
      k: ${{ secrets.NPM_TOKEN }}
`
	wf, err := workflow.Parse(".github/workflows/w.yml", []byte(src), workflow.KindWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	b.Add(&workflow.Repo{Workflows: []*workflow.Workflow{wf}}, "o/r")
	inv := b.Build()

	uses := map[string]ActionUse{}
	for _, u := range inv.Actions {
		uses[u.Kind+" "+u.Action+"@"+u.Ref] = u
	}
	if u := uses["action org/tool@v1"]; u.Count != 2 || u.Pinned {
		t.Errorf("org/tool should be counted twice (case-insensitive) and unpinned: %+v", u)
	}
	if u := uses["action actions/checkout@0123456789abcdef0123456789abcdef01234567"]; !u.Pinned {
		t.Errorf("SHA ref should be pinned: %+v", u)
	}
	if _, ok := uses["reusable-workflow org/wf/.github/workflows/x.yml@main"]; !ok {
		t.Errorf("reusable workflow missing: %v", uses)
	}
	if _, ok := uses["docker node@20"]; !ok {
		t.Errorf("container image missing: %v", uses)
	}
	if len(inv.Actions) != 4 { // the local action is not inventoried
		t.Errorf("actions = %d, want 4", len(inv.Actions))
	}
	if inv.PinnedRatio != 0.2 { // 1 of 5 references
		t.Errorf("pinned ratio = %v, want 0.2", inv.PinnedRatio)
	}
	secrets := map[string]int{}
	for _, s := range inv.Secrets {
		secrets[s.Name] = s.Count
	}
	if secrets["NPM_TOKEN"] != 2 || secrets["DEPLOY_KEY"] != 1 {
		t.Errorf("secrets = %v", secrets)
	}
	if len(inv.Runners) != 2 || len(inv.Triggers) != 2 {
		t.Errorf("runners=%v triggers=%v", inv.Runners, inv.Triggers)
	}
}
