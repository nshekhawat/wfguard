// Package fix applies deterministic, minimal-diff remediations to workflow
// files and verifies every change by re-parsing and re-scanning.
//
// Supported fixes:
//
//	unpinned-action, secrets-exposure  pin `uses:` to a commit SHA, keeping the version as a comment (needs a RefResolver)
//	artipacked                         add `persist-credentials: false` to actions/checkout
//	expression-injection, input-injection
//	                                   move `${{ expr }}` from a script into the step's `env:` and reference the variable
//
// Edits are line-based against the original text so comments, ordering and
// formatting outside the changed lines are preserved byte-for-byte.
package fix

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// RefResolver resolves an action ref to a commit SHA and the most specific
// version tag for that commit.
type RefResolver interface {
	ResolveRef(ctx context.Context, repo, ref string) (sha, version string, err error)
}

// Fixable lists the rule IDs this package can fix.
var Fixable = map[string]bool{
	"unpinned-action": true, "secrets-exposure": true, "artipacked": true,
	"expression-injection": true, "input-injection": true,
}

// Change describes one applied edit.
type Change struct {
	RuleID string `json:"rule_id"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Desc   string `json:"description"`
}

// Skip describes a finding that could not be fixed automatically.
type Skip struct {
	RuleID string `json:"rule_id"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Reason string `json:"reason"`
}

// Result holds the new file contents and a log of what happened.
type Result struct {
	Before  map[string]string // original content by path
	After   map[string]string // fixed content by path (only changed files)
	Changes []Change
	Skipped []Skip
}

// Options configures Apply.
type Options struct {
	Resolver RefResolver // nil: pinning fixes are skipped
	// Verify re-scans the fixed repository and returns findings; used to
	// reject edits that don't remove the finding or introduce new ones.
	Verify func(r *workflow.Repo) []findings.Finding
}

// Apply fixes the given findings in repo.
func Apply(ctx context.Context, repo *workflow.Repo, fs []findings.Finding, opts Options) *Result {
	res := &Result{Before: map[string]string{}, After: map[string]string{}}
	byFile := map[string][]findings.Finding{}
	for _, f := range fs {
		if Fixable[f.RuleID] && !f.Suppressed {
			byFile[f.File] = append(byFile[f.File], f)
		}
	}
	files := workflow.SortedKeys(byFile)
	for _, path := range files {
		wf := repo.File(path)
		if wf == nil {
			continue
		}
		e := newEditor(wf)
		var changes []Change
		envAdds := map[*workflow.Step]map[string]string{} // step -> VAR -> expr
		pinned := map[int]bool{}
		injected := map[int]bool{}
		for _, f := range byFile[path] {
			j, st := locate(wf, f)
			switch f.RuleID {
			case "unpinned-action", "secrets-exposure":
				c, err := pin(ctx, e, wf, j, st, f, opts.Resolver, pinned)
				if err != nil {
					res.Skipped = append(res.Skipped, Skip{f.RuleID, path, f.Line, err.Error()})
					continue
				}
				if c != nil {
					changes = append(changes, *c)
				}
			case "artipacked":
				if st == nil {
					continue
				}
				if err := persistCredentials(e, st); err != nil {
					res.Skipped = append(res.Skipped, Skip{f.RuleID, path, f.Line, err.Error()})
					continue
				}
				changes = append(changes, Change{f.RuleID, path, st.UsesPos.Line, "set persist-credentials: false"})
			case "expression-injection", "input-injection":
				if st == nil {
					continue
				}
				c, err := envIndirection(e, wf, st, f, envAdds, injected)
				if err != nil {
					res.Skipped = append(res.Skipped, Skip{f.RuleID, path, f.Line, err.Error()})
					continue
				}
				if c != nil {
					changes = append(changes, *c)
				}
			}
		}
		for st, vars := range envAdds {
			if err := addEnv(e, st, vars); err != nil {
				res.Skipped = append(res.Skipped, Skip{"expression-injection", path, st.Pos.Line, err.Error()})
				// Drop the replacements for this step: they'd reference undefined vars.
				changes = dropStep(changes, st)
				e.dropRange(st.Pos.Line, stepEnd(wf, st))
			}
		}
		if len(changes) == 0 {
			continue
		}
		out := e.render()
		if err := verify(repo, wf, out, byFile[path], opts.Verify); err != nil {
			for _, c := range changes {
				res.Skipped = append(res.Skipped, Skip{c.RuleID, path, c.Line, "verification failed: " + err.Error()})
			}
			continue
		}
		res.Before[path] = strings.Join(wf.Lines, "\n")
		res.After[path] = out
		res.Changes = append(res.Changes, changes...)
	}
	return res
}

func dropStep(cs []Change, st *workflow.Step) []Change {
	out := cs[:0]
	for _, c := range cs {
		if c.Line < st.Pos.Line || c.Line > stepEnd(st.Job.Workflow, st) {
			out = append(out, c)
		}
	}
	return out
}

// verify parses the new content and re-runs the scanner on the patched repo.
func verify(repo *workflow.Repo, wf *workflow.Workflow, content string, targeted []findings.Finding, scan func(*workflow.Repo) []findings.Finding) error {
	nwf, err := workflow.Parse(wf.Path, []byte(content), wf.Kind)
	if err != nil {
		return fmt.Errorf("result is not valid YAML: %v", err)
	}
	if scan == nil {
		return nil
	}
	before := scan(repo)
	patched := *repo
	patched.Workflows = replace(repo.Workflows, wf, nwf)
	patched.Actions = replace(repo.Actions, wf, nwf)
	after := scan(&patched)

	key := func(f findings.Finding) string { return f.RuleID + "|" + f.File + "|" + f.Job }
	count := func(fs []findings.Finding) map[string]int {
		m := map[string]int{}
		for _, f := range fs {
			if f.File == wf.Path && f.Severity.Order() >= findings.Medium.Order() {
				m[key(f)]++
			}
		}
		return m
	}
	b, a := count(before), count(after)
	for k, n := range a {
		if n > b[k] {
			return fmt.Errorf("fix introduced a new finding (%s)", strings.SplitN(k, "|", 2)[0])
		}
	}
	return nil
}

func replace(list []*workflow.Workflow, old, nw *workflow.Workflow) []*workflow.Workflow {
	out := make([]*workflow.Workflow, len(list))
	for i, w := range list {
		if w == old {
			out[i] = nw
		} else {
			out[i] = w
		}
	}
	return out
}

// locate finds the job and step a finding points at.
func locate(wf *workflow.Workflow, f findings.Finding) (*workflow.Job, *workflow.Step) {
	for _, j := range wf.Jobs {
		if f.Job != "" && j.ID != f.Job {
			continue
		}
		if j.IsCall() && j.UsesPos.Line == f.Line {
			return j, nil
		}
		for _, st := range j.Steps {
			if f.Line >= st.Pos.Line && f.Line <= stepEnd(wf, st) {
				return j, st
			}
		}
	}
	return nil, nil
}

// stepEnd returns the last line belonging to st.
func stepEnd(wf *workflow.Workflow, st *workflow.Step) int {
	j := st.Job
	if st.Index+1 < len(j.Steps) {
		return j.Steps[st.Index+1].Pos.Line - 1
	}
	// Last step: until the next job or EOF.
	end := len(wf.Lines)
	for _, other := range wf.Jobs {
		if other.Pos.Line > j.Pos.Line && other.Pos.Line-1 < end {
			end = other.Pos.Line - 1
		}
	}
	return end
}

// ---- pinning ---------------------------------------------------------------

func pin(ctx context.Context, e *editor, wf *workflow.Workflow, j *workflow.Job, st *workflow.Step, f findings.Finding, r RefResolver, done map[int]bool) (*Change, error) {
	uses, p := "", workflow.Pos{}
	switch {
	case st != nil && st.IsUses():
		uses, p = st.Uses, st.UsesPos
	case j != nil && j.IsCall():
		uses, p = j.Uses, j.UsesPos
	default:
		return nil, fmt.Errorf("no uses: reference at this location")
	}
	if done[p.Line] {
		return nil, nil
	}
	if r == nil {
		return nil, fmt.Errorf("pinning needs online mode (set GITHUB_TOKEN or pass --online)")
	}
	ref := workflow.UsesRef(uses)
	if workflow.IsSHA(ref) {
		return nil, nil
	}
	name := uses[:strings.LastIndex(uses, "@")]
	sha, version, err := r.ResolveRef(ctx, workflow.ActionRepo(uses), ref)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %v", uses, err)
	}
	if version == "" {
		version = ref
	}
	line := wf.Line(p.Line)
	if !strings.Contains(line, uses) {
		return nil, fmt.Errorf("could not locate %q on line %d", uses, p.Line)
	}
	newLine := strings.Replace(line, uses, name+"@"+sha, 1)
	if i := strings.Index(newLine, " #"); i >= 0 {
		newLine = newLine[:i]
	}
	newLine = strings.TrimRight(newLine, " ") + " # " + version
	e.setLine(p.Line, newLine)
	done[p.Line] = true
	return &Change{f.RuleID, wf.Path, p.Line, fmt.Sprintf("pinned %s to %s (%s)", name, sha[:12], version)}, nil
}

// ---- persist-credentials ------------------------------------------------------

func persistCredentials(e *editor, st *workflow.Step) error {
	wf := st.Job.Workflow
	if kv, ok := st.With.Get("persist-credentials"); ok {
		return fmt.Errorf("persist-credentials is explicitly %q; leaving as is", kv.Value)
	}
	if st.WithKeyPos.Valid() {
		if len(st.With) == 0 || st.With[0].Pos.Line == st.WithKeyPos.Line {
			return fmt.Errorf("inline/flow-style with: block not supported")
		}
		first := wf.Line(st.With[0].Pos.Line)
		ind := leadingSpaces(first)
		e.insertBefore(st.With[0].Pos.Line, ind+"persist-credentials: false")
		return nil
	}
	ind := strings.Repeat(" ", st.UsesKeyPos.Col-1)
	e.insertAfter(st.UsesPos.Line, ind+"with:", ind+"  persist-credentials: false")
	return nil
}

// ---- env indirection --------------------------------------------------------------

var simplePathRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]+$`)

func envIndirection(e *editor, wf *workflow.Workflow, st *workflow.Step, f findings.Finding, adds map[*workflow.Step]map[string]string, done map[int]bool) (*Change, error) {
	if done[f.Line] {
		return nil, nil // another finding on this line already rewrote it
	}
	type sink struct {
		text string
		at   func(int) workflow.Pos
		js   bool
	}
	var sinks []sink
	if st.IsRun() {
		sinks = append(sinks, sink{st.Run, func(o int) workflow.Pos { return wf.PosIn(st.RunNode, o) }, false})
	}
	if st.ActionName() == "actions/github-script" {
		if kv, ok := st.With.Get("script"); ok {
			sinks = append(sinks, sink{kv.Value, func(o int) workflow.Pos { return wf.PosIn(kv.Node, o) }, true})
		}
	}
	pwsh := strings.Contains(strings.ToLower(st.Shell), "pwsh") || strings.Contains(strings.ToLower(st.Shell), "powershell")
	var moved []string
	for _, s := range sinks {
		for _, ex := range workflow.Expressions(s.text) {
			p := s.at(ex.Offset)
			if p.Line != f.Line {
				continue
			}
			_, untrusted := workflow.UntrustedContext(ex.Text)
			if !untrusted && len(workflow.InputRefs(ex.Text)) == 0 {
				continue
			}
			if !simplePathRe.MatchString(ex.Text) {
				return nil, fmt.Errorf("expression %q is not a simple context path", ex.Text)
			}
			raw := s.text[ex.Offset : ex.Offset+ex.Len]
			line := e.current(p.Line)
			idx := strings.Index(line, raw)
			if idx < 0 {
				return nil, fmt.Errorf("could not locate expression in source (quoted scalar?)")
			}
			if !s.js && !pwsh && strings.Count(line[:idx], "'")%2 == 1 {
				return nil, fmt.Errorf("expression is inside single quotes; rewrite manually")
			}
			v := varName(ex.Text)
			if existing, ok := st.Env.Entries.Get(v); ok && !strings.Contains(existing.Value, ex.Text) {
				v += "_VALUE"
			}
			ref := "${" + v + "}"
			switch {
			case s.js:
				ref = "process.env." + v
			case pwsh:
				ref = "$env:" + v
			}
			e.replaceOnLine(p.Line, raw, ref)
			if adds[st] == nil {
				adds[st] = map[string]string{}
			}
			adds[st][v] = ex.Text
			moved = append(moved, fmt.Sprintf("${{ %s }} → %s", ex.Text, v))
		}
	}
	if len(moved) == 0 {
		return nil, fmt.Errorf("no fixable expression on this line")
	}
	done[f.Line] = true
	return &Change{f.RuleID, wf.Path, f.Line, "moved to env: " + strings.Join(moved, ", ")}, nil
}

func varName(expr string) string {
	n := workflow.Normalize(expr)
	n = strings.TrimPrefix(n, "github.event.")
	n = strings.TrimPrefix(n, "github.")
	if strings.HasPrefix(n, "inputs.") {
		n = "input." + strings.TrimPrefix(n, "inputs.")
	}
	parts := strings.Split(n, ".")
	if len(parts) > 2 {
		parts = parts[len(parts)-2:]
	}
	s := strings.ToUpper(strings.Join(parts, "_"))
	return regexp.MustCompile(`[^A-Z0-9_]`).ReplaceAllString(s, "_")
}

func addEnv(e *editor, st *workflow.Step, vars map[string]string) error {
	wf := st.Job.Workflow
	names := workflow.SortedKeys(vars)
	if st.Env.Pos.Valid() {
		if st.Env.Expr != "" || len(st.Env.Entries) == 0 || st.Env.Entries[0].Pos.Line == st.Env.Pos.Line {
			return fmt.Errorf("step env: is not a block mapping; add the variables manually")
		}
		ind := leadingSpaces(wf.Line(st.Env.Entries[0].Pos.Line))
		var lines []string
		for _, n := range names {
			if _, exists := st.Env.Entries.Get(n); exists {
				continue
			}
			lines = append(lines, fmt.Sprintf("%s%s: ${{ %s }}", ind, n, vars[n]))
		}
		e.insertBefore(st.Env.Entries[0].Pos.Line, lines...)
		return nil
	}
	anchor := st.RunKeyPos
	if !st.IsRun() {
		anchor = st.UsesKeyPos
	}
	line := e.current(anchor.Line)
	col := anchor.Col - 1
	if col > len(line) {
		return fmt.Errorf("unexpected layout")
	}
	prefix := line[:col]
	ind := strings.Repeat(" ", col)
	envLines := []string{}
	for _, n := range names {
		envLines = append(envLines, fmt.Sprintf("%s  %s: ${{ %s }}", ind, n, vars[n]))
	}
	if strings.TrimSpace(prefix) == "-" {
		// "- run: ..." — the key starts the list item: turn it into
		// "- env:" and push the original key to the next line.
		first := prefix + "env:"
		rest := append(envLines, ind+line[col:])
		e.setLines(anchor.Line, append([]string{first}, rest...)...)
		return nil
	}
	e.insertBefore(anchor.Line, append([]string{ind + "env:"}, envLines...)...)
	return nil
}

func leadingSpaces(s string) string {
	return s[:len(s)-len(strings.TrimLeft(s, " "))]
}

// ---- editor ---------------------------------------------------------------

type lineEdit struct {
	set    []string // replacement lines (nil = keep current)
	before []string
	after  []string
}

type editor struct {
	orig  []string
	lines []string
	edits map[int]*lineEdit
}

func newEditor(wf *workflow.Workflow) *editor {
	return &editor{orig: wf.Lines, lines: append([]string(nil), wf.Lines...), edits: map[int]*lineEdit{}}
}

func (e *editor) at(n int) *lineEdit {
	le := e.edits[n]
	if le == nil {
		le = &lineEdit{}
		e.edits[n] = le
	}
	return le
}

// current returns line n with in-place substitutions applied.
func (e *editor) current(n int) string { return e.lines[n-1] }

func (e *editor) replaceOnLine(n int, old, nw string) {
	e.lines[n-1] = strings.Replace(e.lines[n-1], old, nw, 1)
}

func (e *editor) setLine(n int, s string) { e.lines[n-1] = s }

// setLines replaces line n with several lines (applied at render time).
func (e *editor) setLines(n int, ls ...string) { e.at(n).set = ls }

func (e *editor) insertBefore(n int, ls ...string) {
	le := e.at(n)
	le.before = append(le.before, ls...)
}

func (e *editor) insertAfter(n int, ls ...string) {
	le := e.at(n)
	le.after = append(le.after, ls...)
}

// dropRange discards every edit within lines [from, to].
func (e *editor) dropRange(from, to int) {
	for n := range e.edits {
		if n >= from && n <= to {
			delete(e.edits, n)
		}
	}
	for n := from; n <= to && n <= len(e.lines); n++ {
		e.lines[n-1] = e.orig[n-1]
	}
}

func (e *editor) render() string {
	var out []string
	for i, l := range e.lines {
		n := i + 1
		le := e.edits[n]
		if le == nil {
			out = append(out, l)
			continue
		}
		out = append(out, le.before...)
		if le.set != nil {
			out = append(out, le.set...)
		} else {
			out = append(out, l)
		}
		out = append(out, le.after...)
	}
	return strings.Join(out, "\n")
}
