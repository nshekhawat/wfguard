package workflow

import "testing"

func TestLockfileLocked(t *testing.T) {
	l, err := ParseLockfile([]byte(`version: 'v0.0.3'
workflows:
    '.github/workflows/ci.yml':
        - 'actions/checkout@v7.0.1'
        - 'github/codeql-action@v4.39.5'
dependencies:
    'actions/checkout@v7.0.1':
        ref: 'v7.0.1'
        commit: 'sha1-3d3c42e5aac5ba805825da76410c181273ba90b1'
    'github/codeql-action@v4.39.5':
        ref: 'v4.39.5'
        commit: 'sha1-915412ff23e8b7659517e607487dbeae018f2934'
    'octo/nocommit@v1':
        ref: 'v1'
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, uses string
		want       bool
	}{
		{".github/workflows/ci.yml", "actions/checkout@v7.0.1", true},
		{".github/workflows/ci.yml", "Actions/Checkout@v7.0.1", true},                   // case-insensitive repo
		{".github/workflows/ci.yml", "github/codeql-action/upload-sarif@v4.39.5", true}, // sub-path action
		{".github/workflows/ci.yml", "actions/checkout@v7.0.2", false},                  // other ref
		{".github/workflows/release.yml", "actions/checkout@v7.0.1", false},             // workflow not onboarded
		{"tools/action.yml", "actions/checkout@v7.0.1", true},                           // composite action: dependency locked
		{"tools/action.yml", "octo/nocommit@v1", false},                                 // no commit recorded
		{".github/workflows/ci.yml", "./local", false},
	} {
		if got := l.Locked(c.path, c.uses); got != c.want {
			t.Errorf("Locked(%s, %s) = %v, want %v", c.path, c.uses, got, c.want)
		}
	}
	var nilLock *Lockfile
	if nilLock.Locked(".github/workflows/ci.yml", "actions/checkout@v7.0.1") {
		t.Error("nil lockfile locks nothing")
	}
	if _, err := ParseLockfile([]byte("workflows: [")); err == nil {
		t.Error("invalid YAML should fail")
	}
}
