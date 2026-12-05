package llm

import (
	"fmt"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// SurfaceInput describes the audit work for one trigger surface: a single
// (workflow, trigger) pair, plus the deterministic findings already known
// for that file so the agent can confirm, extend or rule them out.
type SurfaceInput struct {
	Workflow   *workflow.Workflow
	Trigger    string
	Suspicions []findings.Finding
}

// BuildSurfaceInput renders the user message for one Agent.Run session. The
// workflow source is included verbatim with line numbers so the model can
// cite exact locations.
func BuildSurfaceInput(s SurfaceInput) string {
	if s.Workflow == nil {
		return "(empty surface — no workflow attached)"
	}
	wf := s.Workflow
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Trigger surface: %s on `%s`\n\n", wf.Path, s.Trigger)
	if p := wf.PrivilegedUntrustedTriggers(); len(p) > 0 {
		fmt.Fprintf(&sb, "Privileged triggers reachable by outsiders: %s\n", strings.Join(p, ", "))
	}
	if wf.Permissions.Set {
		fmt.Fprintf(&sb, "Workflow-level permissions are declared (line %d).\n", wf.Permissions.Pos.Line)
	} else {
		sb.WriteString("Workflow-level permissions: not declared (token gets the repository default).\n")
	}

	sb.WriteString("\n## Source\n\n```yaml\n")
	sb.WriteString(NumberedSource(wf))
	sb.WriteString("```\n\n## Findings from the deterministic pass\n\n")
	if len(s.Suspicions) == 0 {
		sb.WriteString("(none)\n\n")
	} else {
		for _, f := range s.Suspicions {
			fmt.Fprintf(&sb, "- [%s/%s] %s at %s — %s\n", f.Severity, f.Confidence, f.RuleID, f.Location(), oneLine(f.Message, 240))
		}
		sb.WriteString("\n")
	}
	sb.WriteString("## Your task\n\n")
	sb.WriteString("Look for exploitable issues the deterministic findings above do NOT already cover: multi-step taint " +
		"(e.g. attacker data written to a file then executed), risky behaviour inside referenced actions (use get_action_source), " +
		"weak gates, and severity corrections. Do not re-submit findings that are already listed unless you are correcting " +
		"their severity. Each confirmed issue becomes one `submit_finding` call. When done, reply with no tool calls.\n")
	return sb.String()
}

// NumberedSource renders the workflow source with 1-based line numbers.
func NumberedSource(wf *workflow.Workflow) string {
	var sb strings.Builder
	for i, l := range wf.Lines {
		if i == len(wf.Lines)-1 && l == "" {
			break
		}
		fmt.Fprintf(&sb, "%4d | %s\n", i+1, l)
	}
	return sb.String()
}
