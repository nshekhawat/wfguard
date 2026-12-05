// Package ingest discovers and parses the GitHub Actions files of a
// repository: workflows under .github/workflows and every local action.yml.
//
// It reads through an fs.FS so the same code serves local directories
// (os.DirFS) and repositories fetched over the GitHub API (see internal/remote).
package ingest

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// NotableFiles are recorded in Repo.Files when present; rules use them for
// posture checks (lockfile, Dependabot, CODEOWNERS).
var NotableFiles = []string{
	".github/workflows/actions.lock",
	".github/dependabot.yml",
	".github/dependabot.yaml",
	".github/CODEOWNERS",
	"CODEOWNERS",
	"docs/CODEOWNERS",
}

// skipDirs are never descended into when searching for action.yml files.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true,
	"venv": true, "dist": true, "build": true, "target": true,
}

// ScanDir loads the repository rooted at a local directory.
func ScanDir(root string) (*workflow.Repo, []error) {
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return nil, []error{fmt.Errorf("%s: not a directory", root)}
	}
	repo, errs := Load(os.DirFS(root), root)
	if repo != nil && repo.Owner == "" {
		repo.Owner = gitOwner(root)
	}
	return repo, errs
}

var remoteURLRe = regexp.MustCompile(`(?m)^\s*url\s*=\s*\S*?[:/]([A-Za-z0-9_.-]+)/[A-Za-z0-9_.-]+?(\.git)?\s*$`)

// gitOwner returns the owner of the "origin" remote in root/.git/config.
func gitOwner(root string) string {
	b, err := os.ReadFile(filepath.Join(root, ".git", "config"))
	if err != nil {
		return ""
	}
	cfg := string(b)
	if i := strings.Index(cfg, `[remote "origin"]`); i >= 0 {
		cfg = cfg[i:]
	}
	if m := remoteURLRe.FindStringSubmatch(cfg); m != nil {
		return m[1]
	}
	return ""
}

// Load discovers workflows and local actions in fsys. Parse errors on
// individual files are returned alongside whatever did parse.
func Load(fsys fs.FS, name string) (*workflow.Repo, []error) {
	repo := &workflow.Repo{Name: name, Files: map[string]bool{}}
	var errs []error

	// Workflows: GitHub only loads files directly in .github/workflows.
	if entries, err := fs.ReadDir(fsys, ".github/workflows"); err == nil {
		for _, e := range entries {
			if e.IsDir() || !isYAML(e.Name()) {
				continue
			}
			p := ".github/workflows/" + e.Name()
			wf, err := parseFile(fsys, p, workflow.KindWorkflow)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			repo.Workflows = append(repo.Workflows, wf)
		}
	}

	// Local actions anywhere in the tree.
	_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != "." && (skipDirs[d.Name()] || (strings.HasPrefix(d.Name(), ".") && d.Name() != ".github")) {
				return fs.SkipDir
			}
			return nil
		}
		base := path.Base(p)
		if base != "action.yml" && base != "action.yaml" {
			return nil
		}
		a, err := parseFile(fsys, p, workflow.KindAction)
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		repo.Actions = append(repo.Actions, a)
		return nil
	})

	for _, f := range NotableFiles {
		if _, err := fs.Stat(fsys, f); err == nil {
			repo.Files[f] = true
		}
	}
	if repo.Files[workflow.LockfilePath] {
		b, err := fs.ReadFile(fsys, workflow.LockfilePath)
		if err == nil {
			repo.Lockfile, err = workflow.ParseLockfile(b)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}

	sort.Slice(repo.Workflows, func(i, j int) bool { return repo.Workflows[i].Path < repo.Workflows[j].Path })
	sort.Slice(repo.Actions, func(i, j int) bool { return repo.Actions[i].Path < repo.Actions[j].Path })
	return repo, errs
}

func parseFile(fsys fs.FS, p string, kind workflow.FileKind) (*workflow.Workflow, error) {
	b, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	wf, err := workflow.Parse(p, b, kind)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return wf, nil
}

func isYAML(name string) bool {
	return strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")
}
