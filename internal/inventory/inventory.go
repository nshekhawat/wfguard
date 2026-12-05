// Package inventory builds an "Actions bill of materials" for one or more
// repositories: every action and reusable workflow referenced (with pin
// status), the secrets workflows read, runner labels and triggers in use.
package inventory

import (
	"sort"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// ActionUse aggregates references to one action at one ref.
type ActionUse struct {
	Action string   `json:"action"` // owner/repo[/path]
	Ref    string   `json:"ref"`
	Kind   string   `json:"kind"`             // action | reusable-workflow | docker
	Pinned bool     `json:"pinned"`           // SHA/digest, or locked
	Locked bool     `json:"locked,omitempty"` // pinned via the workflow lockfile
	Count  int      `json:"count"`
	Repos  []string `json:"repos,omitempty"`
	Files  []string `json:"files"`
}

// Count is a name with an occurrence count and the repos it appears in.
type Count struct {
	Name  string   `json:"name"`
	Count int      `json:"count"`
	Repos []string `json:"repos,omitempty"`
}

// Inventory is the aggregated BOM.
type Inventory struct {
	Repositories int         `json:"repositories"`
	Workflows    int         `json:"workflows"`
	LocalActions int         `json:"local_actions"`
	Actions      []ActionUse `json:"actions"`
	Secrets      []Count     `json:"secrets"`
	Runners      []Count     `json:"runners"`
	Triggers     []Count     `json:"triggers"`
	// PinnedRatio is the share of remote references pinned to a SHA/digest.
	PinnedRatio float64 `json:"pinned_ratio"`
}

// Builder accumulates repositories.
type Builder struct {
	inv     Inventory
	actions map[string]*ActionUse
	secrets map[string]*Count
	runners map[string]*Count
	trig    map[string]*Count
}

// NewBuilder returns an empty builder.
func NewBuilder() *Builder {
	return &Builder{
		actions: map[string]*ActionUse{},
		secrets: map[string]*Count{}, runners: map[string]*Count{}, trig: map[string]*Count{},
	}
}

// Add records one repository. repoName may be "" for single-repo scans.
func (b *Builder) Add(r *workflow.Repo, repoName string) {
	b.inv.Repositories++
	b.inv.Workflows += len(r.Workflows)
	b.inv.LocalActions += len(r.Actions)
	for _, wf := range r.All() {
		for _, t := range wf.On.Names() {
			bump(b.trig, t, repoName)
		}
		for _, kv := range wf.Env.Entries {
			b.secretsIn(kv.Value, repoName)
		}
		for _, j := range wf.Jobs {
			for _, l := range j.RunsOn {
				bump(b.runners, l, repoName)
			}
			if j.IsCall() && !workflow.IsLocalUses(j.Uses) {
				b.use(j.Uses, "reusable-workflow", wf.Path, repoName, r.Lockfile)
			}
			for _, kv := range append(append(workflow.Map{}, j.Env.Entries...), j.With...) {
				b.secretsIn(kv.Value, repoName)
			}
			for _, kv := range j.Secrets {
				b.secretsIn(kv.Value, repoName)
			}
			if j.ContainerImage != "" {
				b.use("docker://"+j.ContainerImage, "docker", wf.Path, repoName, r.Lockfile)
			}
			for _, st := range j.Steps {
				switch {
				case strings.HasPrefix(st.Uses, "docker://"):
					b.use(st.Uses, "docker", wf.Path, repoName, r.Lockfile)
				case st.IsUses() && !workflow.IsLocalUses(st.Uses):
					b.use(st.Uses, "action", wf.Path, repoName, r.Lockfile)
				}
				b.secretsIn(st.Run, repoName)
				for _, kv := range append(append(workflow.Map{}, st.With...), st.Env.Entries...) {
					b.secretsIn(kv.Value, repoName)
				}
			}
		}
	}
}

func (b *Builder) use(uses, kind, file, repo string, lock *workflow.Lockfile) {
	name, ref := uses, ""
	if kind == "docker" {
		img := strings.TrimPrefix(uses, "docker://")
		name = img
		if i := strings.Index(img, "@"); i >= 0 {
			name, ref = img[:i], img[i+1:]
		} else if i := strings.LastIndex(img, ":"); i > strings.LastIndex(img, "/") {
			name, ref = img[:i], img[i+1:]
		}
	} else if i := strings.LastIndex(uses, "@"); i >= 0 {
		name, ref = strings.ToLower(uses[:i]), uses[i+1:]
	}
	key := kind + "|" + name + "@" + ref
	u := b.actions[key]
	if u == nil {
		pinned := workflow.IsSHA(ref) || strings.HasPrefix(ref, "sha256:")
		u = &ActionUse{Action: name, Ref: ref, Kind: kind, Pinned: pinned}
		b.actions[key] = u
	}
	// The lockfile is per workflow, so one unlocked use marks the whole
	// entry unpinned; Locked records that at least one use is locked.
	if kind == "action" && !workflow.IsSHA(ref) {
		locked := lock.Locked(file, uses)
		if u.Count == 0 {
			u.Pinned, u.Locked = locked, locked
		} else if !locked {
			u.Pinned = false
		}
	}
	u.Count++
	u.Files = addUniq(u.Files, file)
	if repo != "" {
		u.Repos = addUniq(u.Repos, repo)
	}
}

func (b *Builder) secretsIn(s, repo string) {
	for _, e := range workflow.Expressions(s) {
		n := workflow.Normalize(e.Text)
		for _, part := range strings.Split(n, "secrets.")[1:] {
			name := part
			if i := strings.IndexFunc(part, func(r rune) bool {
				return !(r == '_' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
			}); i >= 0 {
				name = part[:i]
			}
			if name != "" {
				bump(b.secrets, strings.ToUpper(name), repo)
			}
		}
	}
}

func bump(m map[string]*Count, name, repo string) {
	c := m[name]
	if c == nil {
		c = &Count{Name: name}
		m[name] = c
	}
	c.Count++
	if repo != "" {
		c.Repos = addUniq(c.Repos, repo)
	}
}

func addUniq(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// Build returns the sorted inventory.
func (b *Builder) Build() *Inventory {
	inv := b.inv
	pinned, total := 0, 0
	for _, u := range b.actions {
		inv.Actions = append(inv.Actions, *u)
		total += u.Count
		if u.Pinned {
			pinned += u.Count
		}
	}
	sort.Slice(inv.Actions, func(i, j int) bool {
		if inv.Actions[i].Count != inv.Actions[j].Count {
			return inv.Actions[i].Count > inv.Actions[j].Count
		}
		return inv.Actions[i].Action+inv.Actions[i].Ref < inv.Actions[j].Action+inv.Actions[j].Ref
	})
	if total > 0 {
		inv.PinnedRatio = float64(pinned) / float64(total)
	}
	inv.Secrets, inv.Runners, inv.Triggers = sorted(b.secrets), sorted(b.runners), sorted(b.trig)
	return &inv
}

func sorted(m map[string]*Count) []Count {
	out := make([]Count, 0, len(m))
	for _, c := range m {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	return out
}
