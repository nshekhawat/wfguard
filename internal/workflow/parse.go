package workflow

import (
	"bytes"
	"fmt"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Parse parses a workflow (or, if kind is KindAction, an action.yml) from src.
// path is the repo-relative path recorded in findings.
func Parse(path string, src []byte, kind FileKind) (*Workflow, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	w := &Workflow{
		Path:  path,
		Kind:  kind,
		Lines: strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n"),
		CRLF:  strings.Contains(string(src), "\r\n"),
	}
	if len(doc.Content) == 0 {
		return nil, fmt.Errorf("empty document")
	}
	root := deref(doc.Content[0])
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("top level is not a mapping")
	}
	w.Root = root

	if kind == KindAction {
		parseAction(w, root)
	} else {
		parseWorkflow(w, root)
	}
	if w.Name == "" {
		w.Name = defaultName(path, kind)
	}
	return w, nil
}

func defaultName(p string, kind FileKind) string {
	if kind == KindAction {
		return path.Dir(p)
	}
	base := path.Base(p)
	return strings.TrimSuffix(strings.TrimSuffix(base, ".yml"), ".yaml")
}

func parseWorkflow(w *Workflow, root *yaml.Node) {
	forEachPair(root, func(k, v *yaml.Node) {
		switch k.Value {
		case "name":
			w.Name = v.Value
		case "on", "true": // YAML 1.1 parsers read bare `on` as boolean true
			w.On = parseTriggers(v, k)
		case "permissions":
			w.Permissions = parsePermissions(k, v)
		case "env":
			w.Env = parseEnv(k, v)
		case "defaults":
			w.DefaultShell = defaultShell(v)
		case "jobs":
			if v.Kind != yaml.MappingNode {
				return
			}
			forEachPair(v, func(jk, jv *yaml.Node) {
				w.Jobs = append(w.Jobs, parseJob(w, jk, jv))
			})
		}
	})
}

func parseAction(w *Workflow, root *yaml.Node) {
	forEachPair(root, func(k, v *yaml.Node) {
		switch k.Value {
		case "name":
			w.Name = v.Value
		case "inputs":
			forEachPair(v, func(ik, _ *yaml.Node) { w.ActionInputs = append(w.ActionInputs, ik.Value) })
		case "runs":
			job := &Job{ID: "(composite)", Pos: pos(k), Workflow: w}
			forEachPair(v, func(rk, rv *yaml.Node) {
				switch rk.Value {
				case "using":
					w.ActionUsing = rv.Value
				case "image":
					w.ActionImage = rv.Value
				case "main":
					w.ActionMain = rv.Value
				case "steps":
					job.Steps = parseSteps(job, rv)
				}
			})
			if len(job.Steps) > 0 {
				w.Jobs = append(w.Jobs, job)
			}
		}
	})
}

func parseTriggers(v, k *yaml.Node) Triggers {
	t := Triggers{Events: map[string]*yaml.Node{}, Pos: pos(k)}
	switch v.Kind {
	case yaml.ScalarNode:
		t.Events[v.Value] = nil
	case yaml.SequenceNode:
		for _, c := range v.Content {
			t.Events[deref(c).Value] = nil
		}
	case yaml.MappingNode:
		forEachPair(v, func(ek, ev *yaml.Node) { t.Events[ek.Value] = ev })
	}
	return t
}

func parsePermissions(k, v *yaml.Node) Permissions {
	p := Permissions{Set: true, Pos: pos(k), Scopes: map[string]string{}}
	switch v.Kind {
	case yaml.ScalarNode:
		p.All = v.Value
	case yaml.MappingNode:
		forEachPair(v, func(sk, sv *yaml.Node) { p.Scopes[sk.Value] = sv.Value })
	}
	return p
}

func parseEnv(k, v *yaml.Node) Env {
	e := Env{Pos: pos(k)}
	if v.Kind == yaml.ScalarNode {
		e.Expr = v.Value
		return e
	}
	e.Entries = parseMap(v)
	return e
}

func parseMap(v *yaml.Node) Map {
	var m Map
	forEachPair(v, func(k, val *yaml.Node) {
		kv := KV{Key: k.Value, Pos: pos(val), Node: val}
		if !kv.Pos.Valid() {
			kv.Pos = pos(k)
		}
		if val.Kind == yaml.ScalarNode {
			kv.Value = val.Value
		} else {
			kv.Value = render(val)
		}
		m = append(m, kv)
	})
	return m
}

// defaultShell reads run.shell from a `defaults:` mapping.
func defaultShell(v *yaml.Node) string {
	var sh string
	forEachPair(v, func(k, rv *yaml.Node) {
		if k.Value == "run" {
			forEachPair(rv, func(sk, sv *yaml.Node) {
				if sk.Value == "shell" {
					sh = sv.Value
				}
			})
		}
	})
	return sh
}

func parseJob(w *Workflow, k, v *yaml.Node) *Job {
	j := &Job{ID: k.Value, Pos: pos(k), Workflow: w}
	forEachPair(v, func(jk, jv *yaml.Node) {
		switch jk.Value {
		case "name":
			j.Name = jv.Value
		case "if":
			j.If, j.IfPos = scalarText(jv), pos(jv)
		case "runs-on":
			j.RunsOnPos = pos(jk)
			switch jv.Kind {
			case yaml.MappingNode: // runs-on: {group: x, labels: [...]}
				forEachPair(jv, func(rk, rv *yaml.Node) {
					if rk.Value == "labels" || rk.Value == "group" {
						j.RunsOn = append(j.RunsOn, scalarList(rv)...)
					}
				})
			default:
				j.RunsOn = scalarList(jv)
			}
		case "permissions":
			j.Permissions = parsePermissions(jk, jv)
		case "env":
			j.Env = parseEnv(jk, jv)
		case "defaults":
			j.DefaultShell = defaultShell(jv)
		case "needs":
			j.Needs = scalarList(jv)
		case "environment":
			j.EnvironmentPos = pos(jk)
			if jv.Kind == yaml.MappingNode {
				forEachPair(jv, func(ek, ev *yaml.Node) {
					if ek.Value == "name" {
						j.Environment = ev.Value
					}
				})
			} else {
				j.Environment = jv.Value
			}
		case "container":
			if jv.Kind == yaml.ScalarNode {
				j.ContainerImage, j.ContainerImagePos = jv.Value, pos(jv)
			} else {
				forEachPair(jv, func(ck, cv *yaml.Node) {
					if ck.Value == "image" {
						j.ContainerImage, j.ContainerImagePos = cv.Value, pos(cv)
					}
				})
			}
		case "services":
			forEachPair(jv, func(sk, sv *yaml.Node) {
				forEachPair(sv, func(ik, iv *yaml.Node) {
					if ik.Value == "image" {
						j.ServiceImages = append(j.ServiceImages, KV{Key: sk.Value, Value: iv.Value, Pos: pos(iv), Node: iv})
					}
				})
			})
		case "steps":
			j.Steps = parseSteps(j, jv)
		case "uses":
			j.Uses, j.UsesPos = jv.Value, pos(jv)
		case "with":
			j.With = parseMap(jv)
		case "secrets":
			j.SecretsPos = pos(jk)
			if jv.Kind == yaml.ScalarNode && jv.Value == "inherit" {
				j.SecretsInherit = true
			} else {
				j.Secrets = parseMap(jv)
			}
		}
	})
	return j
}

func parseSteps(j *Job, v *yaml.Node) []*Step {
	if v.Kind != yaml.SequenceNode {
		return nil
	}
	var out []*Step
	for i, sn := range v.Content {
		sn = deref(sn)
		st := &Step{Index: i, Pos: pos(sn), Job: j}
		forEachPair(sn, func(k, val *yaml.Node) {
			switch k.Value {
			case "id":
				st.ID = val.Value
			case "name":
				st.Name = val.Value
			case "if":
				st.If, st.IfPos = scalarText(val), pos(val)
			case "uses":
				st.Uses, st.UsesPos, st.UsesKeyPos = val.Value, pos(val), pos(k)
				st.UsesComment = cleanComment(val.LineComment)
				if st.UsesComment == "" {
					st.UsesComment = cleanComment(k.LineComment)
				}
			case "run":
				st.Run, st.RunNode, st.RunPos, st.RunKeyPos = val.Value, val, pos(val), pos(k)
			case "shell":
				st.Shell = val.Value
			case "working-directory":
				st.WorkingDir = val.Value
			case "with":
				st.With, st.WithKeyPos = parseMap(val), pos(k)
			case "env":
				st.Env = parseEnv(k, val)
			}
		})
		out = append(out, st)
	}
	return out
}

// PosIn returns the position of byte offset off inside scalar node n.
// Block scalars (| and >) start on the line after the indicator.
// posInFolded locates offset off of a folded (`>`) scalar in the source.
// Folding joins source lines, so newlines in the value do not map to source
// lines; instead the token at off is searched for in the block's lines.
func (w *Workflow) posInFolded(n *yaml.Node, off int) (Pos, bool) {
	needle := n.Value[off:]
	if i := strings.IndexAny(needle, " \t\n"); i >= 0 {
		needle = needle[:i]
	}
	if needle == "" {
		return Pos{}, false
	}
	skip := strings.Count(n.Value[:off], needle)
	indent := -1
	for line := n.Line + 1; line <= len(w.Lines); line++ {
		src := w.Line(line)
		if strings.TrimSpace(src) == "" {
			continue
		}
		ind := len(src) - len(strings.TrimLeft(src, " "))
		if indent < 0 {
			indent = ind
		} else if ind < indent {
			break // end of the block
		}
		for from := 0; ; {
			i := strings.Index(src[from:], needle)
			if i < 0 {
				break
			}
			if skip == 0 {
				return Pos{Line: line, Col: from + i + 1}, true
			}
			skip--
			from += i + len(needle)
		}
	}
	return Pos{}, false
}

func (w *Workflow) PosIn(n *yaml.Node, off int) Pos {
	if n == nil {
		return Pos{}
	}
	if off < 0 || off > len(n.Value) {
		return pos(n)
	}
	if n.Style&yaml.FoldedStyle != 0 {
		if p, ok := w.posInFolded(n, off); ok {
			return p
		}
	}
	before := n.Value[:off]
	nl := strings.Count(before, "\n")
	line := n.Line + nl
	if n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		line++
	}
	col := n.Column
	if nl > 0 || n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		// Locate the text of the current logical line in the source line.
		cur := before[strings.LastIndex(before, "\n")+1:]
		rest := n.Value[off:]
		if i := strings.IndexByte(rest, '\n'); i >= 0 {
			rest = rest[:i]
		}
		src := w.Line(line)
		if i := strings.Index(src, cur+rest); i >= 0 {
			col = i + len(cur) + 1
		} else {
			col = len(src) - len(strings.TrimLeft(src, " \t")) + 1
		}
	} else {
		col = n.Column + off
		if n.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 {
			col++
		}
	}
	return Pos{Line: line, Col: col}
}

// PosOf returns the position of the first occurrence of sub inside scalar
// node n, or the node's own position if not found.
func (w *Workflow) PosOf(n *yaml.Node, sub string) Pos {
	if n == nil {
		return Pos{}
	}
	if i := strings.Index(n.Value, sub); i >= 0 {
		return w.PosIn(n, i)
	}
	return pos(n)
}

// ---- yaml helpers ----------------------------------------------------------

func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		return deref(n.Content[0])
	}
	return n
}

// forEachPair iterates over a mapping node's pairs, following aliases and
// expanding `<<` merge keys.
func forEachPair(n *yaml.Node, fn func(k, v *yaml.Node)) {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], deref(n.Content[i+1])
		if k.Value == "<<" {
			if v.Kind == yaml.SequenceNode {
				for _, m := range v.Content {
					forEachPair(m, fn)
				}
			} else {
				forEachPair(v, fn)
			}
			continue
		}
		fn(k, v)
	}
}

func pos(n *yaml.Node) Pos {
	if n == nil {
		return Pos{}
	}
	return Pos{Line: n.Line, Col: n.Column}
}

func scalarText(n *yaml.Node) string {
	if n.Kind == yaml.ScalarNode {
		return n.Value
	}
	return render(n)
}

func render(n *yaml.Node) string {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	_ = enc.Encode(n)
	return strings.TrimSpace(b.String())
}

func cleanComment(c string) string {
	c = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(c), "#"))
	c = strings.TrimPrefix(c, "tag=")
	c = strings.TrimPrefix(c, "pin@")
	if f := strings.Fields(c); len(f) > 0 {
		return f[0]
	}
	return ""
}

// SortedKeys returns m's keys sorted (small utility used across packages).
func SortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
