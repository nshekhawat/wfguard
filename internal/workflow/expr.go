package workflow

import (
	"regexp"
	"strings"
)

// Expr is one `${{ ... }}` occurrence inside a string.
type Expr struct {
	Text   string // the inner expression, trimmed
	Offset int    // byte offset of "${{" in the containing string
	Len    int    // length of the full "${{ ... }}" span
}

// Expressions returns every `${{ ... }}` in s.
func Expressions(s string) []Expr {
	var out []Expr
	i := 0
	for {
		start := strings.Index(s[i:], "${{")
		if start < 0 {
			return out
		}
		start += i
		end := strings.Index(s[start:], "}}")
		if end < 0 {
			return out
		}
		end += start
		out = append(out, Expr{
			Text:   strings.TrimSpace(s[start+3 : end]),
			Offset: start,
			Len:    end + 2 - start,
		})
		i = end + 2
	}
}

var bracketRe = regexp.MustCompile(`\[\s*['"]([^'"]+)['"]\s*\]`)

// Normalize lower-cases an expression and rewrites bracket property access
// (`github.event['pull_request']`) into dotted form. Contexts are
// case-insensitive in GitHub Actions.
func Normalize(expr string) string {
	expr = bracketRe.ReplaceAllString(expr, ".$1")
	return strings.ToLower(expr)
}

// untrustedPatterns are contexts whose value an external attacker controls
// (PR/issue/comment text, branch names, commit metadata).
var untrustedPatterns = []*regexp.Regexp{
	regexp.MustCompile(`github\.event\.(pull_request|issue|discussion)\.(title|body)\b`),
	regexp.MustCompile(`github\.event\.(comment|review|review_comment|discussion_comment)\.body\b`),
	regexp.MustCompile(`github\.event\.pull_request\.head\.(ref|label)\b`),
	regexp.MustCompile(`github\.event\.pull_request\.head\.repo\.(description|homepage|default_branch|name)\b`),
	regexp.MustCompile(`github\.head_ref\b`),
	regexp.MustCompile(`github\.event\.(head_commit|workflow_run\.head_commit)\.(message|author\.(name|email)|committer\.(name|email))\b`),
	regexp.MustCompile(`github\.event\.commits\b`),
	regexp.MustCompile(`github\.event\.workflow_run\.(head_branch|display_title|head_repository\.description)\b`),
	regexp.MustCompile(`github\.event\.workflow_run\.pull_requests\b.*\.head\.ref\b`),
	regexp.MustCompile(`github\.event\.(check_suite|check_run\.check_suite)\.head_branch\b`),
	regexp.MustCompile(`github\.event\.pages\b`),
	regexp.MustCompile(`github\.event\.release\.(body|name)\b`),
	regexp.MustCompile(`github\.event\.(issue|pull_request)\.labels\b.*\.name\b`),
	regexp.MustCompile(`tojson\(\s*github\.event\s*\)`),
	regexp.MustCompile(`tojson\(\s*github\.event\.(pull_request|issue|comment|review|discussion|head_commit|commits|workflow_run)\s*\)`),
}

// UntrustedContext reports whether expr reads an attacker-controlled
// context, returning the matched context path.
func UntrustedContext(expr string) (string, bool) {
	n := Normalize(expr)
	for _, re := range untrustedPatterns {
		if m := re.FindString(n); m != "" {
			return m, true
		}
	}
	return "", false
}

var inputsRe = regexp.MustCompile(`\binputs\.([a-z0-9_-]+)`)

// InputRefs returns the input names referenced by expr (`inputs.foo`).
func InputRefs(expr string) []string {
	var out []string
	for _, m := range inputsRe.FindAllStringSubmatch(Normalize(expr), -1) {
		out = append(out, m[1])
	}
	return out
}

// Trigger classes.
var (
	// PrivilegedUntrusted triggers run in the base repository's context
	// (secrets, write token, cache scope) yet can be initiated by anyone
	// who can open a PR, issue or comment.
	PrivilegedUntrusted = []string{
		"pull_request_target", "workflow_run", "issue_comment", "issues",
		"discussion", "discussion_comment",
	}
	// Unprivileged triggers can be initiated by outsiders but run with a
	// read-only token and no secrets when the PR comes from a fork.
	Unprivileged = []string{"pull_request", "pull_request_review", "pull_request_review_comment"}
)

// PrivilegedUntrustedTriggers returns the subset of w's triggers that are
// privileged and externally triggerable.
func (w *Workflow) PrivilegedUntrustedTriggers() []string {
	var out []string
	for _, t := range PrivilegedUntrusted {
		if w.On.Has(t) {
			out = append(out, t)
		}
	}
	return out
}

// ExternallyTriggerable reports whether outsiders can start the workflow.
func (w *Workflow) ExternallyTriggerable() bool {
	if len(w.PrivilegedUntrustedTriggers()) > 0 {
		return true
	}
	for _, t := range Unprivileged {
		if w.On.Has(t) {
			return true
		}
	}
	return false
}

// EffectivePermissions returns the job's permissions if set, else the
// workflow's.
func (j *Job) EffectivePermissions() Permissions {
	if j.Permissions.Set {
		return j.Permissions
	}
	return j.Workflow.Permissions
}

// EnvLookup resolves an env var visible to a step: step > job > workflow.
func (s *Step) EnvLookup(name string) (KV, bool) {
	if kv, ok := s.Env.Entries.Get(name); ok {
		return kv, true
	}
	if s.Job != nil {
		if kv, ok := s.Job.Env.Entries.Get(name); ok {
			return kv, true
		}
		if s.Job.Workflow != nil {
			if kv, ok := s.Job.Workflow.Env.Entries.Get(name); ok {
				return kv, true
			}
		}
	}
	return KV{}, false
}

// VisibleEnv returns every env entry visible to the step, innermost winning.
func (s *Step) VisibleEnv() Map {
	seen := map[string]bool{}
	var out Map
	add := func(m Map) {
		for _, kv := range m {
			if !seen[kv.Key] {
				seen[kv.Key] = true
				out = append(out, kv)
			}
		}
	}
	add(s.Env.Entries)
	if s.Job != nil {
		add(s.Job.Env.Entries)
		if s.Job.Workflow != nil {
			add(s.Job.Workflow.Env.Entries)
		}
	}
	return out
}

// ReferencesEnv reports whether a script references env var name in shell
// ($NAME, ${NAME}), PowerShell ($env:NAME) or as process.env.NAME.
func ReferencesEnv(script, name string) bool {
	if name == "" {
		return false
	}
	for _, c := range []string{"$" + name, "${" + name, "$env:" + name, "${env:" + name, "process.env." + name, "os.environ['" + name, `os.environ["` + name, "os.getenv('" + name, `os.getenv("` + name} {
		if hasWordOccurrence(script, c) {
			return true
		}
	}
	return false
}

func hasWordOccurrence(s, sub string) bool {
	idx := 0
	for {
		i := strings.Index(s[idx:], sub)
		if i < 0 {
			return false
		}
		end := idx + i + len(sub)
		if end >= len(s) || !isWordChar(s[end]) || strings.HasSuffix(sub, "'") || strings.HasSuffix(sub, `"`) {
			return true
		}
		idx = idx + i + 1
	}
}

func isWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}
