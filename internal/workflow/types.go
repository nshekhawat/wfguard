// Package workflow is wfguard's position-aware model of GitHub Actions
// workflow files and action metadata files (action.yml).
//
// The model is built by walking yaml.Node trees (see parse.go) rather than by
// struct decoding, for two reasons:
//
//   - every key and value keeps its line/column, so findings can point at the
//     exact line in SARIF, the terminal and inline-ignore comments;
//   - legal-but-irregular YAML (e.g. `env: ${{ fromJSON(...) }}`, numeric env
//     values, anchors) never aborts the parse.
package workflow

import (
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// FileKind distinguishes workflow files from action metadata files.
type FileKind int

const (
	KindWorkflow FileKind = iota // .github/workflows/*.yml
	KindAction                   // action.yml / action.yaml (composite, node, docker)
)

// Pos is a 1-based line/column position in the source file. Zero means unknown.
type Pos struct {
	Line int `json:"line"`
	Col  int `json:"column"`
}

// Valid reports whether the position is known.
func (p Pos) Valid() bool { return p.Line > 0 }

// KV is one key/value pair from a YAML mapping (env:, with:, secrets: ...).
// Value is the scalar text; non-scalar values are rendered to YAML.
type KV struct {
	Key   string
	Value string
	Pos   Pos        // position of the value (falls back to the key)
	Node  *yaml.Node // value node, for sub-line positioning
}

// Map is an ordered list of KV pairs.
type Map []KV

// Get returns the KV with the given key (case-sensitive) and whether it exists.
func (m Map) Get(key string) (KV, bool) {
	for _, kv := range m {
		if kv.Key == key {
			return kv, true
		}
	}
	return KV{}, false
}

// Value returns the value for key, or "".
func (m Map) Value(key string) string {
	kv, _ := m.Get(key)
	return kv.Value
}

// Env is an env: block. Expr is set when the whole block is a single
// expression (`env: ${{ fromJSON(inputs.env) }}`), in which case Entries is
// empty.
type Env struct {
	Entries Map
	Expr    string
	Pos     Pos
}

// Permissions models a permissions: block.
type Permissions struct {
	Set    bool              // the key was present
	All    string            // "read-all" | "write-all" | "" (scoped form)
	Scopes map[string]string // scope -> read|write|none
	Pos    Pos
}

// Grants reports whether the block grants write on scope (or write-all).
func (p Permissions) Grants(scope, level string) bool {
	if p.All == "write-all" {
		return true
	}
	if p.All == "read-all" {
		return level == "read"
	}
	v := p.Scopes[scope]
	if level == "read" {
		return v == "read" || v == "write"
	}
	return v == level
}

// Triggers models the on: block.
type Triggers struct {
	// Events maps event name to its config node (nil for list/string form).
	Events map[string]*yaml.Node
	Pos    Pos
}

// Has reports whether the trigger set includes event.
func (t Triggers) Has(event string) bool {
	_, ok := t.Events[event]
	return ok
}

// Names returns the trigger names, sorted.
func (t Triggers) Names() []string {
	out := make([]string, 0, len(t.Events))
	for k := range t.Events {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Filter returns the string list under on.<event>.<key> (e.g. branches,
// types, workflows). Scalars are returned as a one-element list.
func (t Triggers) Filter(event, key string) []string {
	n := t.Events[event]
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return scalarList(n.Content[i+1])
		}
	}
	return nil
}

// Workflow is one parsed workflow or action metadata file.
type Workflow struct {
	Path  string   // repo-relative path, forward slashes
	Kind  FileKind // workflow or action
	Name  string
	Lines []string // raw source lines (index 0 == line 1)
	CRLF  bool     // source used CRLF line endings

	// DefaultShell is defaults.run.shell.
	DefaultShell string

	On          Triggers
	Permissions Permissions
	Env         Env
	Jobs        []*Job // in file order

	// Action-only fields.
	ActionUsing  string // runs.using: composite | node20 | docker ...
	ActionImage  string // runs.image for docker actions
	ActionInputs []string
	// ActionPre/ActionMain/ActionPost are the JS entry points, when present.
	ActionMain string

	Root *yaml.Node
}

// IsAction reports whether this file is an action.yml.
func (w *Workflow) IsAction() bool { return w.Kind == KindAction }

// Job looks up a job by id.
func (w *Workflow) Job(id string) *Job {
	for _, j := range w.Jobs {
		if j.ID == id {
			return j
		}
	}
	return nil
}

// Line returns the 1-based source line, or "".
func (w *Workflow) Line(n int) string {
	if n <= 0 || n > len(w.Lines) {
		return ""
	}
	return w.Lines[n-1]
}

// Job is one job in a workflow. Composite actions are modelled as a workflow
// with a single synthetic job whose ID is "(composite)".
type Job struct {
	ID        string
	Name      string
	Pos       Pos
	If        string
	IfPos     Pos
	RunsOn    []string
	RunsOnPos Pos
	// DefaultShell is the job's defaults.run.shell.
	DefaultShell string
	Permissions  Permissions
	Env          Env
	Needs        []string

	// Environment is the deployment environment name ("" if none).
	Environment    string
	EnvironmentPos Pos

	ContainerImage    string
	ContainerImagePos Pos
	ServiceImages     Map // service name -> image

	Steps []*Step

	// Reusable workflow call form (jobs.<id>.uses).
	Uses           string
	UsesPos        Pos
	With           Map
	SecretsInherit bool
	Secrets        Map
	SecretsPos     Pos

	Workflow *Workflow // back-pointer
}

// IsCall reports whether the job calls a reusable workflow.
func (j *Job) IsCall() bool { return j.Uses != "" }

// Step is one step in a job.
type Step struct {
	Index   int
	ID      string
	Name    string
	Pos     Pos
	If      string
	IfPos   Pos
	Uses    string
	UsesPos Pos
	// UsesComment is the trailing comment on the uses: line, e.g. "v4.2.1".
	UsesComment string
	Run         string
	RunNode     *yaml.Node
	RunPos      Pos
	Shell       string
	WorkingDir  string
	With        Map
	Env         Env

	// Key positions (the `key:` token, not the value), for editors/fixers.
	UsesKeyPos Pos
	RunKeyPos  Pos
	WithKeyPos Pos

	Job *Job // back-pointer
}

// IsUses reports whether the step invokes an action.
func (s *Step) IsUses() bool { return s.Uses != "" }

// IsRun reports whether the step runs a script.
func (s *Step) IsRun() bool { return s.Run != "" }

// Label is a short human label: the step name, id, or index.
func (s *Step) Label() string {
	switch {
	case s.Name != "":
		return s.Name
	case s.ID != "":
		return s.ID
	}
	return ""
}

// ActionName returns the lower-cased "owner/repo[/path]" part of uses: with
// the ref stripped, or "" for local/docker references.
func (s *Step) ActionName() string { return ActionName(s.Uses) }

// IsLocalUses reports whether uses: refers to a path in the same repository:
// "./path" (relative to the workspace) or "$/path" (relative to the
// repository at the workflow's own ref).
func IsLocalUses(uses string) bool {
	return strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "$/")
}

// ActionName returns the lower-cased "owner/repo[/path]" for a uses: string.
func ActionName(uses string) string {
	if uses == "" || IsLocalUses(uses) || strings.HasPrefix(uses, "docker://") {
		return ""
	}
	if i := strings.LastIndex(uses, "@"); i >= 0 {
		uses = uses[:i]
	}
	return strings.ToLower(uses)
}

// ActionRepo returns the lower-cased "owner/repo" for a uses: string.
func ActionRepo(uses string) string {
	n := ActionName(uses)
	parts := strings.SplitN(n, "/", 3)
	if len(parts) < 2 {
		return ""
	}
	return parts[0] + "/" + parts[1]
}

// UsesRef returns the ref after '@', or "".
func UsesRef(uses string) string {
	if i := strings.LastIndex(uses, "@"); i >= 0 {
		return uses[i+1:]
	}
	return ""
}

// IsSHA reports whether ref is a full 40-char (or 64-char SHA-256) hex commit.
func IsSHA(ref string) bool {
	if len(ref) != 40 && len(ref) != 64 {
		return false
	}
	for _, c := range ref {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Repo is the set of files wfguard analyzes for one repository.
type Repo struct {
	// Name is a display name: a local path or "owner/repo".
	Name string
	// Owner is the repository owner (org/user) when known; actions and
	// reusable workflows from the same owner are treated as first-party.
	Owner     string
	Workflows []*Workflow
	Actions   []*Workflow // local action.yml files
	// Files lists other notable repo-relative paths that exist (lockfile,
	// dependabot config, CODEOWNERS).
	Files map[string]bool
	// Lockfile is the parsed workflow lockfile, nil when absent or invalid.
	Lockfile *Lockfile
}

// All returns workflows followed by actions.
func (r *Repo) All() []*Workflow {
	out := make([]*Workflow, 0, len(r.Workflows)+len(r.Actions))
	out = append(out, r.Workflows...)
	return append(out, r.Actions...)
}

// File looks up a workflow or action by repo-relative path.
func (r *Repo) File(path string) *Workflow {
	for _, w := range r.All() {
		if w.Path == path {
			return w
		}
	}
	return nil
}

// LocalAction resolves a local `uses: ./path` reference to its action.yml.
func (r *Repo) LocalAction(uses string) *Workflow {
	if !IsLocalUses(uses) {
		return nil
	}
	dir := strings.TrimSuffix(uses[2:], "/")
	for _, a := range r.Actions {
		d := strings.TrimSuffix(strings.TrimSuffix(a.Path, "action.yml"), "action.yaml")
		d = strings.TrimSuffix(d, "/")
		if d == dir {
			return a
		}
	}
	return nil
}

// LocalWorkflow resolves a local reusable-workflow reference
// (`uses: ./.github/workflows/x.yml`).
func (r *Repo) LocalWorkflow(uses string) *Workflow {
	if !IsLocalUses(uses) {
		return nil
	}
	p := uses[2:]
	if i := strings.LastIndex(p, "@"); i >= 0 {
		p = p[:i]
	}
	for _, w := range r.Workflows {
		if w.Path == p {
			return w
		}
	}
	return nil
}

func scalarList(n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return []string{n.Value}
	case yaml.SequenceNode:
		var out []string
		for _, c := range n.Content {
			if c.Kind == yaml.ScalarNode {
				out = append(out, c.Value)
			}
		}
		return out
	}
	return nil
}

// EffectiveShell returns the shell family a run step executes in: "posix"
// (bash/sh), "pwsh" (pwsh/powershell), another shell's name as written
// (python, cmd, ...), or "" when it cannot be determined (for example a
// matrix-driven runs-on with no explicit shell).
func (s *Step) EffectiveShell() string {
	sh := s.Shell
	if sh == "" && s.Job != nil {
		sh = s.Job.DefaultShell
		if sh == "" && s.Job.Workflow != nil {
			sh = s.Job.Workflow.DefaultShell
		}
	}
	if sh != "" {
		f := strings.Fields(strings.ToLower(sh))
		if len(f) == 0 || strings.Contains(sh, "${{") {
			return ""
		}
		switch f[0] {
		case "bash", "sh":
			return "posix"
		case "pwsh", "powershell":
			return "pwsh"
		}
		return f[0]
	}
	if s.Job == nil || len(s.Job.RunsOn) == 0 {
		return ""
	}
	if s.Job.Workflow != nil && s.Job.Workflow.Kind == KindAction {
		return "" // composite steps must declare a shell
	}
	for _, l := range s.Job.RunsOn {
		l = strings.ToLower(l)
		if strings.Contains(l, "${{") {
			return ""
		}
		if strings.Contains(l, "windows") {
			return "pwsh"
		}
	}
	return "posix"
}
