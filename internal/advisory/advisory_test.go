package advisory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAffects(t *testing.T) {
	a := Advisory{Ranges: []string{">= 1.0.0, < 2.3.4", "= 3.0.0"}}
	cases := map[string][2]bool{ // version -> {affected, determinate}
		"v1.0.0": {true, true}, "2.3.3": {true, true}, "v2.3.4": {false, true}, "3.0.0": {true, true},
		"v0.9": {false, true}, "v2": {false, true}, // floating v2 tracks the newest 2.x (>= 2.3.4)
		"v1": {true, true}, "main": {false, false}, "": {false, false},
	}
	for v, want := range cases {
		aff, det := a.Affects(v)
		if aff != want[0] || det != want[1] {
			t.Errorf("Affects(%q) = %v,%v want %v,%v", v, aff, det, want[0], want[1])
		}
	}
	if aff, _ := (Advisory{Ranges: []string{"<= 45.0.7"}}).Affects("v45.0.7"); !aff {
		t.Error("<= bound")
	}
}

func TestBuiltinAndExtraDB(t *testing.T) {
	db := Builtin()
	if len(db.Lookup("TJ-Actions/Changed-Files")) == 0 {
		t.Fatal("case-insensitive lookup failed")
	}
	p := filepath.Join(t.TempDir(), "extra.json")
	if err := os.WriteFile(p, []byte(`[{"repo":"acme/evil","date":"2026-01-01","summary":"s","url":"u"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := db.LoadFile(p); err != nil || len(db.Lookup("acme/evil")) != 1 {
		t.Fatalf("extra db: %v", err)
	}
}
