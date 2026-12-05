package ingest

import (
	"testing"
	"testing/fstest"

	"github.com/nshekhawat/wfguard/v2/internal/inventory"
)

func TestLoad(t *testing.T) {
	fsys := fstest.MapFS{
		".github/workflows/ci.yml":       {Data: []byte("on: push\njobs:\n  a:\n    runs-on: [ubuntu-latest]\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo ${{ secrets.NPM_TOKEN }}\n      - uses: ./.github/actions/x\n")},
		".github/workflows/broken.yml":   {Data: []byte("on: [\n")},
		".github/workflows/notes.txt":    {Data: []byte("x")},
		".github/workflows/nested/x.yml": {Data: []byte("on: push\n")},
		".github/actions/x/action.yml":   {Data: []byte("name: x\nruns:\n  using: composite\n  steps:\n    - run: echo\n      shell: bash\n")},
		"node_modules/pkg/action.yml":    {Data: []byte("name: ignored\n")},
		".github/workflows/actions.lock": {Data: []byte("workflows:\n  .github/workflows/ci.yml: ['actions/checkout@v4']\ndependencies:\n  actions/checkout@v4: {ref: v4, commit: sha1-abc}\n")},
		".github/CODEOWNERS":             {Data: []byte("* @me")},
	}
	r, errs := Load(fsys, "t")
	if len(errs) != 1 {
		t.Errorf("want 1 parse error (broken.yml), got %v", errs)
	}
	if len(r.Workflows) != 1 || len(r.Actions) != 1 {
		t.Fatalf("workflows=%d actions=%d", len(r.Workflows), len(r.Actions))
	}
	if !r.Lockfile.Locked(".github/workflows/ci.yml", "actions/checkout@v4") {
		t.Error("lockfile not parsed")
	}
	if r.LocalAction("./.github/actions/x") == nil {
		t.Error("local action not resolvable")
	}
	if !r.Files[".github/workflows/actions.lock"] || !r.Files[".github/CODEOWNERS"] {
		t.Errorf("notable files: %v", r.Files)
	}

	b := inventory.NewBuilder()
	b.Add(r, "")
	inv := b.Build()
	if len(inv.Actions) != 1 || inv.Actions[0].Action != "actions/checkout" || !inv.Actions[0].Locked {
		t.Errorf("inventory actions: %+v", inv.Actions)
	}
	if len(inv.Secrets) != 1 || inv.Secrets[0].Name != "NPM_TOKEN" || len(inv.Runners) != 1 {
		t.Errorf("inventory secrets/runners: %+v %+v", inv.Secrets, inv.Runners)
	}
}

func TestLoadInvalidLockfile(t *testing.T) {
	r, errs := Load(fstest.MapFS{
		".github/workflows/ci.yml":       {Data: []byte("on: push\njobs: {}\n")},
		".github/workflows/actions.lock": {Data: []byte("workflows: [\n")},
	}, "t")
	if len(errs) != 1 || r.Lockfile != nil || !r.Files[".github/workflows/actions.lock"] {
		t.Fatalf("invalid lockfile should be reported and ignored: lock=%v errs=%v", r.Lockfile, errs)
	}
}
