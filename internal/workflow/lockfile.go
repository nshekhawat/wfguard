package workflow

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// LockfilePath is where GitHub Actions workflow lockfiles live.
const LockfilePath = ".github/workflows/actions.lock"

// Lockfile is the parsed .github/workflows/actions.lock written by
// `gh actions-lock`. Only the fields wfguard needs are read.
type Lockfile struct {
	// Workflows maps a workflow path to the action keys
	// ("owner/repo@ref") it is onboarded with.
	Workflows map[string][]string `yaml:"workflows"`
	// Dependencies maps an action key to its locked commit.
	Dependencies map[string]LockedDependency `yaml:"dependencies"`

	deps map[string]LockedDependency // lower-cased keys
}

// LockedDependency is one locked action.
type LockedDependency struct {
	Ref    string `yaml:"ref"`
	Commit string `yaml:"commit"` // e.g. "sha1-<40 hex>"
}

// ParseLockfile parses an actions.lock file.
func ParseLockfile(src []byte) (*Lockfile, error) {
	var l Lockfile
	if err := yaml.Unmarshal(src, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", LockfilePath, err)
	}
	l.deps = map[string]LockedDependency{}
	for k, d := range l.Dependencies {
		l.deps[strings.ToLower(k)] = d
	}
	return &l, nil
}

// Locked reports whether uses (a remote step action "owner/repo[/path]@ref"),
// referenced from the file at path, is pinned through the lockfile: the
// workflow is onboarded with that action and the dependency has a commit.
// Composite actions (path not listed under workflows) count as locked when
// the dependency itself is locked, because their dependencies are recorded
// under the workflows that call them.
func (l *Lockfile) Locked(path, uses string) bool {
	if l == nil {
		return false
	}
	repo, ref := ActionRepo(uses), UsesRef(uses)
	if repo == "" || ref == "" {
		return false
	}
	key := repo + "@" + strings.ToLower(ref)
	if d, ok := l.deps[key]; !ok || d.Commit == "" {
		return false
	}
	listed, onboarded := l.Workflows[path]
	if !onboarded {
		return !strings.HasPrefix(path, ".github/workflows/")
	}
	for _, k := range listed {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}
