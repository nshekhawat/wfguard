package rules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// ---- self-hosted-runner -----------------------------------------------------

// SelfHostedRunner flags self-hosted runners on workflows that outsiders
// can trigger (PyTorch, Shai-Hulud 2.0 runner registration).
type SelfHostedRunner struct{}

func (SelfHostedRunner) Meta() Meta {
	return Meta{
		ID: "self-hosted-runner", Title: "Self-hosted runner reachable from untrusted triggers",
		Category: CatRunners, Severity: findings.High, Confidence: findings.ConfMedium,
		Summary: "A job on a self-hosted runner runs for fork PRs, issues or comments.",
		Description: "Non-ephemeral self-hosted runners keep state between jobs. Code from a fork PR can persist on the machine, steal later " +
			"jobs' secrets, or pivot into the internal network. GitHub's \"potentially malicious run\" approval holds do not apply to private repositories.",
		Remediation: "Use GitHub-hosted or ephemeral (just-in-time) runners for untrusted triggers, require approval for all outside " +
			"collaborators, and restrict self-hosted runner groups to trusted repositories and workflows.",
		References: []string{"https://docs.github.com/en/actions/hosting-your-own-runners/managing-self-hosted-runners/about-self-hosted-runners#self-hosted-runner-security"},
		CWE:        []string{"CWE-250", "CWE-668"},
	}
}

func (r SelfHostedRunner) Check(c *Context) []findings.Finding {
	m := r.Meta()
	extra := optStrings(c.Opts, m.ID, "labels")
	var out []findings.Finding
	cg := callGraph(c.Repo)
	for _, wf := range c.Repo.Workflows {
		for _, j := range wf.Jobs {
			label := selfHostedLabel(j.RunsOn, extra)
			if label == "" {
				continue
			}
			ev, chain, guard := untrustedReach(cg, wf, j, map[string]bool{})
			if len(ev) == 0 {
				continue
			}
			f := c.New(m, wf, j, nil, j.RunsOnPos)
			if chain == "" {
				f.Message = fmt.Sprintf("Job runs on self-hosted runner `%s` and the workflow triggers on %s.", label, strings.Join(ev, ", "))
			} else {
				f.Message = fmt.Sprintf("Job runs on self-hosted runner `%s` and is reachable from %s via %s (workflow_call).", label, strings.Join(ev, ", "), chain)
			}
			if guard != "" {
				f.Severity = findings.Medium
				f.Message += " Guarded by " + guard + "."
			}
			f.Evidence = "runs-on: " + strings.Join(j.RunsOn, ", ")
			f.Fix = "Use GitHub-hosted or ephemeral runners for workflows outsiders can trigger."
			out = append(out, f)
		}
	}
	return out
}

// untrustedEvents returns wf's triggers that outsiders can start.
func untrustedEvents(wf *workflow.Workflow) []string {
	var out []string
	for _, t := range append(append([]string{}, workflow.PrivilegedUntrusted...), workflow.Unprivileged...) {
		if wf.On.Has(t) {
			out = append(out, t)
		}
	}
	return out
}

// untrustedReach returns the untrusted events that can reach job j, walking
// workflow_call edges backwards through local callers. chain is "" when the
// job's own workflow triggers directly, else "caller.yml -> callee.yml".
//
// guard describes the fork/actor gate (see gate) that every untrusted path to
// the job passes through: the job's own, or one on a caller job up each
// workflow_call chain. It is "" as soon as one path is unguarded.
func untrustedReach(cg map[string][]callSite, wf *workflow.Workflow, j *workflow.Job, visiting map[string]bool) (ev []string, chain, guard string) {
	key := wf.Path + "#" + j.ID
	if visiting[key] {
		return nil, "", "" // cycle guard
	}
	visiting[key] = true
	defer delete(visiting, key)

	for _, t := range untrustedEvents(wf) {
		if !excludesEvent(j.If, t) {
			ev = append(ev, t)
		}
	}
	own, _ := gate(j, nil)
	// Without a gate of its own, the job is guarded only if no event reaches
	// it directly and every caller path that reaches it is guarded.
	guarded := own != "" || len(ev) == 0
	for _, cs := range cg[wf.Path] {
		if cs.step != nil {
			continue // composite-action call, not a workflow_call edge
		}
		cev, cchain, cguard := untrustedReach(cg, cs.caller, cs.job, visiting)
		for _, t := range cev {
			if excludesEvent(j.If, t) {
				continue
			}
			// This caller reaches the job with event t.
			switch {
			case cguard == "":
				guarded = false
			case guard == "" && strings.Contains(cguard, " on caller job "):
				guard = cguard
			case guard == "":
				guard = cguard + " on caller job `" + path.Base(cs.caller.Path) + " › " + cs.job.ID + "`"
			}
			if slices.Contains(ev, t) {
				continue
			}
			ev = append(ev, t)
			if chain == "" {
				if cchain == "" {
					chain = path.Base(cs.caller.Path) + " -> " + path.Base(wf.Path)
				} else {
					chain = cchain + " -> " + path.Base(wf.Path)
				}
			}
		}
	}
	switch {
	case own != "":
		guard = own
	case !guarded:
		guard = ""
	}
	return ev, chain, guard
}

// excludesEvent reports whether the job's `if:` condition keeps `event` from
// reaching the job. Conditions containing `||` or a negation (`!` other than
// `!=`) are not analyzed (conservative).
func excludesEvent(cond, event string) bool {
	s := workflow.Normalize(cond)
	if s == "" || strings.Contains(s, "||") || negationRe.MatchString(s) {
		return false
	}
	for _, m := range eventNeRe.FindAllStringSubmatch(s, -1) {
		if m[1] == event {
			return true // github.event_name != 'event'
		}
	}
	if eqs := eventEqRe.FindAllStringSubmatch(s, -1); len(eqs) > 0 {
		for _, m := range eqs {
			if m[1] == event {
				return false // event explicitly allowed by the == allowlist
			}
		}
		return true
	}
	// A branch ref gate only excludes events that run from refs/pull/*/merge;
	// pull_request_target and workflow_run keep the base-branch ref.
	if refEqRe.MatchString(s) && slices.Contains(workflow.Unprivileged, event) {
		return true
	}
	return false
}

var (
	eventNeRe  = regexp.MustCompile(`github\.event_name\s*!=\s*['"]([a-z_]+)['"]`)
	eventEqRe  = regexp.MustCompile(`github\.event_name\s*==\s*['"]([a-z_]+)['"]`)
	refEqRe    = regexp.MustCompile(`github\.ref\s*==\s*['"]refs/heads/`)
	negationRe = regexp.MustCompile(`!([^=]|$)`)
)

func selfHostedLabel(labels, extra []string) string {
	for _, l := range labels {
		ll := strings.ToLower(l)
		if ll == "self-hosted" {
			return l
		}
		for _, e := range extra {
			if strings.EqualFold(e, l) {
				return l
			}
		}
	}
	return ""
}

// ---- ai-agent-untrusted-input -----------------------------------------------

// aiActions are actions that run an LLM agent with tools in the job.
var aiActions = map[string]bool{
	"anthropics/claude-code-action":        true,
	"anthropics/claude-code-base-action":   true,
	"google-github-actions/run-gemini-cli": true,
	"openai/codex-action":                  true,
}

var aiCLIRe = regexp.MustCompile(`(?m)\b(claude|gemini|codex|opencode|aider|cursor-agent|copilot|goose|amp)\b[^\n]*(\s-p\b|--prompt|\bexec\b|--yolo|--dangerously|--print|--allowedtools|--approval-mode)`)

var aiDangerousRe = regexp.MustCompile(`(?i)--dangerously-skip-permissions|--yolo|approval-mode[ =:]+\s*yolo|--allowedtools[^\n]*\bbash\b|allowed_tools:[^\n]*\bbash\b|"?bash\(\*\)|--sandbox\s+danger|danger-full-access`)

// AIAgentUntrustedInput flags AI coding agents running on triggers that
// outsiders control (PromptPwnd, Clinejection, Comment-and-Control).
type AIAgentUntrustedInput struct{}

func (AIAgentUntrustedInput) Meta() Meta {
	return Meta{
		ID: "ai-agent-untrusted-input", Title: "AI agent processes untrusted input with privileges",
		Category: CatAI, Severity: findings.High, Confidence: findings.ConfMedium,
		Summary: "An LLM agent (Claude Code, Gemini CLI, Codex, ...) runs on issues/comments/PR-target events with secrets or a write token.",
		Description: "Issue bodies, comments and PR text are prompts the attacker writes. An agent with shell or file tools, a write-capable " +
			"token or secrets in its environment can be steered into leaking them or modifying the repository — the Clinejection " +
			"compromise of the Cline npm package began with an issue title fed to an agent with Bash. Severity is critical when " +
			"event text is interpolated into the prompt, shell tools are unrestricted, or the action allows non-write users.",
		Remediation: "Run agents on untrusted events without secrets and with a read-only token; restrict tools to an allowlist without shell; " +
			"require a maintainer trigger (label/comment from a collaborator, checked by permission not text); never share cache keys or jobs with release workflows.",
		References: []string{
			"https://adnanthekhan.com/posts/clinejection/",
			"https://www.microsoft.com/en-us/security/blog/2026/06/05/securing-ci-cd-in-agentic-world-claude-code-github-action-case/",
		},
		CWE: []string{"CWE-1427", "CWE-77"},
	}
}

func (r AIAgentUntrustedInput) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	for _, wf := range c.Repo.Workflows {
		trig := wf.PrivilegedUntrustedTriggers()
		if len(trig) == 0 {
			continue
		}
		for _, j := range wf.Jobs {
			for _, st := range j.Steps {
				isAction := aiActions[st.ActionName()]
				isCLI := st.IsRun() && aiCLIRe.MatchString(strings.ToLower(st.Run))
				if !isAction && !isCLI {
					continue
				}
				f := c.New(m, wf, j, st, st.Pos)
				var reasons []string
				all := st.Run
				for _, kv := range st.With {
					all += "\n" + kv.Key + ": " + kv.Value
				}
				if ctx, ok := untrustedIn(all); ok {
					reasons = append(reasons, "event text `"+ctx+"` is interpolated into the prompt")
				}
				if aiDangerousRe.MatchString(all) {
					reasons = append(reasons, "shell tools or permission bypass are enabled")
				}
				for _, k := range []string{"allowed_non_write_users", "allowed_bots"} {
					if strings.TrimSpace(st.With.Value(k)) == "*" {
						reasons = append(reasons, "`"+k+": \"*\"` lets anyone drive the agent")
					}
				}
				if len(reasons) > 0 {
					f.Severity = findings.Critical
					f.Confidence = findings.ConfHigh
				}
				name := st.Uses
				if !isAction {
					name = excerpt(aiCLIRe.FindString(strings.ToLower(st.Run)), 40)
				}
				f.Message = fmt.Sprintf("AI agent `%s` runs on `%s`", name, strings.Join(trig, "/"))
				if len(reasons) > 0 {
					f.Message += "; " + strings.Join(reasons, "; ")
				}
				f.Message += "."
				if g, _ := gate(j, st); g != "" {
					f.Severity = f.Severity.Lower()
					f.Message += " Guarded by " + g + "."
				}
				f.Evidence = sourceLine(wf, fpos(f))
				f.Fix = "Remove secrets/write permissions from the agent job, restrict tools (no shell), and gate on a collaborator permission check."
				out = append(out, f)
			}
		}
	}
	return out
}

// ---- suspicious-exfiltration ------------------------------------------------

// SuspiciousExfiltration detects code patterns used by malicious workflows
// planted with stolen credentials (GhostAction, Gheist, Megalodon,
// wfx-loot) and by memory-scraping payloads (tj-actions, TanStack).
type SuspiciousExfiltration struct{}

func (SuspiciousExfiltration) Meta() Meta {
	return Meta{
		ID: "suspicious-exfiltration", Title: "Possible secret exfiltration or malicious payload",
		Category: CatMalicious, Severity: findings.High, Confidence: findings.ConfMedium,
		Summary: "Script reads runner memory or environment dumps, encodes secrets, or sends the secret set to a network endpoint.",
		Description: "Campaigns using stolen maintainer tokens push workflows that enumerate secrets and POST them out, print them base32/64-encoded " +
			"to logs, or scrape `Runner.Worker` memory. Legitimate workflows almost never need these patterns, so any match deserves review " +
			"— and a check of who added the file.",
		Remediation: "Inspect the commit that introduced this code. If unexpected, disable the workflow, revoke the pusher's tokens, rotate every " +
			"secret the repository/organization exposes, and require CODEOWNERS review for `.github/workflows/**`.",
		References: []string{
			"https://blog.gitguardian.com/ghostaction-campaign-3-325-secrets-stolen/",
			"https://www.stepsecurity.io/blog/megalodon-mass-github-actions-secret-exfiltration-across-5-500-public-repositories",
		},
		CWE: []string{"CWE-506", "CWE-200"},
	}
}

var exfilPatterns = []struct {
	re   *regexp.Regexp
	not  *regexp.Regexp // the matched line must not match this
	sev  findings.Severity
	conf findings.Confidence
	what string
}{
	{re: regexp.MustCompile(`/proc/(\*|\$[a-zA-Z_]+|[0-9]+|\$\(pgrep[^)]*\))/(mem|maps|environ)|Runner\.Worker|gcore\s|memdump`), sev: findings.Critical, conf: findings.ConfHigh, what: "reads another process's memory or environment"},
	{re: regexp.MustCompile(`(?i)\b(curl|wget|nc|ncat|Invoke-WebRequest|iwr)\b[^\n]*\$\{\{\s*tojson\(\s*secrets`), sev: findings.Critical, conf: findings.ConfHigh, what: "sends the full secret set to a network endpoint"},
	{re: regexp.MustCompile(`(?i)tojson\(\s*secrets\s*\)[^\n]*\|\s*(base64|base32|xxd|od|gzip|openssl)|(base64|base32|xxd)[^\n]*tojson\(\s*secrets`), sev: findings.Critical, conf: findings.ConfHigh, what: "encodes the full secret set"},
	// Decoding a base64-stored secret (keystores, certificates) is routine; only encoding defeats log masking.
	{re: regexp.MustCompile(`(?i)\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}[^\n]*\|\s*(base64|base32|xxd|rev|od)\b`), not: regexp.MustCompile(`(?i)\|\s*(base64|base32)\s+(-d|-D|--decode)\b|\|\s*xxd\s+-r`), sev: findings.High, conf: findings.ConfHigh, what: "encodes a secret, which defeats log masking"},
	{re: regexp.MustCompile(`(?i)\b(printenv|env|set)\s*\|\s*(base64|base32|xxd|curl|nc)\b`), sev: findings.High, conf: findings.ConfHigh, what: "encodes or sends the whole environment"},
	{re: regexp.MustCompile(`(?i)base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh\b|echo\s+[A-Za-z0-9+/=]{80,}\s*\|\s*base64`), sev: findings.High, conf: findings.ConfMedium, what: "executes an obfuscated (base64) payload"},
	{re: regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n]*(-d|--data|-F|--upload-file|-T|--post-data)[^\n]*https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}`), sev: findings.High, conf: findings.ConfMedium, what: "uploads data to a raw IP address"},
	{re: regexp.MustCompile(`(?i)(webhook\.site|requestbin|pipedream\.net|ngrok\.io|interact\.sh|oast\.(fun|pro|live|site|online|me)|burpcollaborator)`), sev: findings.High, conf: findings.ConfMedium, what: "contacts a known exfiltration/collaborator service"},
	// Authenticating to an API with a secret is normal; a secret in a request body is only worth a look.
	{re: regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n]*\s(-d|--data(-[a-z]+)?|-F|--form|--post-data)[ =]\S*\$\{\{\s*secrets\.`), sev: findings.Low, conf: findings.ConfLow, what: "sends a secret in a request body"},
}

func (r SuspiciousExfiltration) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	forEachStep(c.Repo, func(wf *workflow.Workflow, j *workflow.Job, st *workflow.Step) {
		for _, s := range codeSinks(wf, st) {
			for _, p := range exfilPatterns {
				var loc []int
				for _, l := range p.re.FindAllStringIndex(s.Text, -1) {
					if p.not == nil || !p.not.MatchString(lineAround(s.Text, l[0])) {
						loc = l
						break
					}
				}
				if loc == nil {
					continue
				}
				f := c.New(m, wf, j, st, s.At(loc[0]))
				f.Severity, f.Confidence = p.sev, p.conf
				f.Message = "Script " + p.what + "."
				f.Evidence = excerpt(lineAround(s.Text, loc[0]), 200)
				f.Fix = "Verify who added this code; if unexpected, treat the repository as compromised and rotate secrets."
				out = append(out, f)
				break
			}
		}
	})
	return out
}

func lineAround(s string, off int) string {
	start := strings.LastIndex(s[:off], "\n") + 1
	end := strings.IndexByte(s[off:], '\n')
	if end < 0 {
		return s[start:]
	}
	return s[start : off+end]
}
