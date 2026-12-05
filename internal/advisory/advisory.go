// Package advisory holds wfguard's threat-intel data model: the embedded
// list of actions known to have been compromised (tag poisoning, impostor
// commits) and GitHub Security Advisory records with version-range matching.
package advisory

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

//go:embed compromised.json
var compromisedJSON []byte

// Compromise is one known compromise of an action repository.
type Compromise struct {
	Repo    string `json:"repo"` // owner/repo, lower-case
	Date    string `json:"date"`
	Summary string `json:"summary"`
	// BadCommits are commit SHAs known to carry the malicious payload.
	BadCommits []string `json:"bad_commits,omitempty"`
	// FixedIn is the first known-good release after the incident, if known.
	FixedIn string `json:"fixed_in,omitempty"`
	URL     string `json:"url"`
}

// DB indexes compromises by repo.
type DB struct {
	byRepo map[string][]Compromise
}

// Builtin returns the embedded compromise database.
func Builtin() *DB {
	db, err := parse(compromisedJSON)
	if err != nil {
		panic(fmt.Sprintf("embedded compromised.json: %v", err))
	}
	return db
}

// LoadFile merges a user-supplied JSON file (same schema as the embedded
// data) into db. Lets enterprises add private threat intel.
func (db *DB) LoadFile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	extra, err := parse(b)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for k, v := range extra.byRepo {
		db.byRepo[k] = append(db.byRepo[k], v...)
	}
	return nil
}

func parse(b []byte) (*DB, error) {
	var list []Compromise
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	db := &DB{byRepo: map[string][]Compromise{}}
	for _, c := range list {
		c.Repo = strings.ToLower(c.Repo)
		db.byRepo[c.Repo] = append(db.byRepo[c.Repo], c)
	}
	return db, nil
}

// Lookup returns compromises recorded for repo ("owner/repo").
func (db *DB) Lookup(repo string) []Compromise {
	if db == nil {
		return nil
	}
	return db.byRepo[strings.ToLower(repo)]
}

// Repos returns every repo in the database.
func (db *DB) Repos() []string {
	var out []string
	for k := range db.byRepo {
		out = append(out, k)
	}
	return out
}

// Advisory is a GitHub Security Advisory affecting an action.
type Advisory struct {
	ID       string   `json:"ghsa_id"`
	CVE      string   `json:"cve_id,omitempty"`
	Summary  string   `json:"summary"`
	Severity string   `json:"severity"`
	URL      string   `json:"html_url"`
	Ranges   []string `json:"ranges"`  // vulnerable_version_range values
	Patched  []string `json:"patched"` // first_patched_version values
}

// Affects reports whether version is inside any vulnerable range.
// determinate is false when version can't be parsed.
func (a Advisory) Affects(version string) (affected, determinate bool) {
	v, ok := ParseVersion(version)
	if !ok {
		return false, false
	}
	for _, r := range a.Ranges {
		if inRange(v, r) {
			return true, true
		}
	}
	return false, true
}

// Version is a dotted numeric version; missing components of a floating
// tag ("v4") are filled with a large number, because a floating major tag
// tracks the newest release in that line.
type Version [3]int

const floating = 1 << 30

// ParseVersion parses "v4", "4.1", "v4.1.2", "4.1.2-beta" (suffix ignored).
func ParseVersion(s string) (Version, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(strings.ToLower(s)), "v")
	if i := strings.IndexAny(s, "-+ "); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return Version{}, false
	}
	parts := strings.Split(s, ".")
	if len(parts) > 3 {
		return Version{}, false
	}
	v := Version{floating, floating, floating}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return Version{}, false
		}
		v[i] = n
	}
	return v, true
}

func cmp(a, b Version) int {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// inRange evaluates a GHSA range such as ">= 1.0.0, < 2.3.4" or "<= 45.0.7".
func inRange(v Version, r string) bool {
	r = strings.TrimSpace(r)
	if r == "" {
		return false
	}
	for _, clause := range strings.Split(r, ",") {
		clause = strings.TrimSpace(clause)
		op := ""
		for _, o := range []string{">=", "<=", ">", "<", "="} {
			if strings.HasPrefix(clause, o) {
				op = o
				break
			}
		}
		bound, ok := parseBound(strings.TrimSpace(strings.TrimPrefix(clause, op)))
		if !ok {
			return false
		}
		c := cmp(v, bound)
		switch op {
		case ">=":
			if c < 0 {
				return false
			}
		case "<=":
			if c > 0 {
				return false
			}
		case ">":
			if c <= 0 {
				return false
			}
		case "<":
			if c >= 0 {
				return false
			}
		default:
			if c != 0 {
				return false
			}
		}
	}
	return true
}

// parseBound parses a range bound; missing components are zero (unlike
// ParseVersion, bounds are exact).
func parseBound(s string) (Version, bool) {
	s = strings.TrimPrefix(strings.ToLower(s), "v")
	var v Version
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return v, false
	}
	for i, p := range parts {
		if j := strings.IndexAny(p, "-+"); j >= 0 {
			p = p[:j]
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return v, false
		}
		v[i] = n
	}
	return v, true
}
