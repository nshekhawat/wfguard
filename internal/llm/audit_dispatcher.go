package llm

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/advisory"
	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/online"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// ActionSourcer fetches the published source of a remote action;
// *online.Client implements it.
type ActionSourcer interface {
	ActionSource(ctx context.Context, uses string) (*online.ActionSource, error)
}

// AuditDispatcher backs the agent tools with concrete Go functions.
//
// It is constructed once per scan and reused across every trigger surface;
// the only mutable state during an Agent.Run is the Accumulator (via
// submit_finding) and CurrentWorkflow (set by the scan loop before each
// surface so tool calls can default to the surface in scope).
type AuditDispatcher struct {
	// Workflows keyed by repo-relative path. Tool args may use the path or
	// the basename.
	Workflows map[string]*workflow.Workflow

	// Actions fetches a remote action's source and metadata (optional).
	Actions ActionSourcer

	// Advisories looks up GHSA advisories for "owner/repo" (optional).
	Advisories func(ctx context.Context, repo string) ([]advisory.Advisory, error)

	// Compromised is wfguard's curated compromise list (optional).
	Compromised *advisory.DB

	// Acc receives every submit_finding call.
	Acc *findings.Accumulator

	// CurrentWorkflow is the path the agent is currently auditing.
	CurrentWorkflow string
}

// Dispatch implements Dispatcher.
func (d *AuditDispatcher) Dispatch(ctx context.Context, name string, args map[string]any) (any, error) {
	switch name {
	case "list_workflows":
		return d.listWorkflows(), nil
	case "get_workflow":
		return d.getWorkflow(args)
	case "get_action_source":
		return d.getActionSource(ctx, args)
	case "resolve_reference":
		return d.resolveReference(ctx, args)
	case "lookup_advisories":
		return d.lookupAdvisories(ctx, args)
	case "trace_expression_flow":
		return d.traceExpressionFlow(args)
	case "submit_finding":
		return d.submitFinding(args)
	}
	return nil, fmt.Errorf("%w: %q", ErrUnknownTool, name)
}

// ----- list_workflows -------------------------------------------------------

func (d *AuditDispatcher) listWorkflows() any {
	names := make([]string, 0, len(d.Workflows))
	for k := range d.Workflows {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		wf := d.Workflows[name]
		out = append(out, map[string]any{"path": wf.Path, "triggers": wf.On.Names(), "is_action": wf.IsAction()})
	}
	return map[string]any{"workflows": out}
}

func (d *AuditDispatcher) lookup(name string) (*workflow.Workflow, error) {
	if wf, ok := d.Workflows[name]; ok {
		return wf, nil
	}
	for _, wf := range d.Workflows {
		if path.Base(wf.Path) == name || strings.HasSuffix(wf.Path, "/"+name) {
			return wf, nil
		}
	}
	return nil, fmt.Errorf("unknown workflow: %q", name)
}

// ----- get_workflow ---------------------------------------------------------

func (d *AuditDispatcher) getWorkflow(args map[string]any) (any, error) {
	name, err := String(args, "name")
	if err != nil {
		return nil, err
	}
	wf, err := d.lookup(name)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"path":     wf.Path,
		"triggers": wf.On.Names(),
		"source":   truncate(NumberedSource(wf), 48_000),
	}, nil
}

// ----- get_action_source ----------------------------------------------------

func (d *AuditDispatcher) getActionSource(ctx context.Context, args map[string]any) (any, error) {
	uses, err := String(args, "uses")
	if err != nil {
		return nil, err
	}
	if d.Actions == nil {
		return nil, fmt.Errorf("GitHub access not configured (offline); cannot fetch action source")
	}
	a, err := d.Actions.ActionSource(ctx, uses)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"uses":         a.Uses,
		"repo":         a.Repo,
		"path":         a.Path,
		"sha":          a.SHA,
		"using":        a.Using,
		"action_yaml":  truncate(a.ActionYAML, 16_000),
		"entry_script": truncate(a.EntryScript, 32_000),
	}, nil
}

// ----- resolve_reference ----------------------------------------------------

func (d *AuditDispatcher) resolveReference(ctx context.Context, args map[string]any) (any, error) {
	uses, err := String(args, "uses")
	if err != nil {
		return nil, err
	}
	if d.Actions == nil {
		return nil, fmt.Errorf("GitHub access not configured (offline); cannot resolve references")
	}
	a, err := d.Actions.ActionSource(ctx, uses)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"uses":           a.Uses,
		"repo":           a.Repo,
		"ref":            a.Ref,
		"sha":            a.SHA,
		"pinned_to_sha":  a.PinnedToSHA,
		"latest_release": a.LatestRelease,
		"well_known_org": a.WellKnownOrg,
	}, nil
}

// ----- lookup_advisories ----------------------------------------------------

func (d *AuditDispatcher) lookupAdvisories(ctx context.Context, args map[string]any) (any, error) {
	a, err := String(args, "action")
	if err != nil {
		return nil, err
	}
	repo := workflow.ActionRepo(a + "@x")
	if repo == "" {
		return nil, fmt.Errorf("%w: expected 'owner/repo', got %q", ErrBadArg, a)
	}
	out := map[string]any{"action": repo, "known_compromised": false, "advisories": []any{}}
	if comps := d.Compromised.Lookup(repo); len(comps) > 0 {
		out["known_compromised"] = true
		out["compromises"] = comps
	}
	if d.Advisories == nil {
		return out, nil
	}
	advs, err := d.Advisories(ctx, repo)
	if err != nil {
		out["advisories_error"] = err.Error()
		return out, nil
	}
	out["advisories"] = advs
	return out, nil
}

// ----- trace_expression_flow ------------------------------------------------

func (d *AuditDispatcher) traceExpressionFlow(args map[string]any) (any, error) {
	wfName, err := String(args, "workflow")
	if err != nil {
		if d.CurrentWorkflow == "" {
			return nil, err
		}
		wfName = d.CurrentWorkflow
	}
	expr, err := String(args, "expr")
	if err != nil {
		return nil, err
	}
	wf, err := d.lookup(wfName)
	if err != nil {
		return nil, err
	}
	var hits []map[string]any
	for i, l := range wf.Lines {
		if strings.Contains(l, expr) {
			hits = append(hits, map[string]any{"line": i + 1, "text": strings.TrimSpace(l)})
		}
	}
	return map[string]any{"workflow": wf.Path, "flow": hits, "count": len(hits)}, nil
}

// ----- submit_finding -------------------------------------------------------

func (d *AuditDispatcher) submitFinding(args map[string]any) (any, error) {
	sev, err := String(args, "severity")
	if err != nil {
		return nil, err
	}
	kind, err := String(args, "kind")
	if err != nil {
		return nil, err
	}
	loc, err := String(args, "location")
	if err != nil {
		return nil, err
	}
	msg, _ := String(args, "message")
	ev, _ := String(args, "evidence")
	fix, err := String(args, "fix")
	if err != nil {
		return nil, err
	}
	severity := findings.Severity(strings.ToLower(strings.TrimSpace(sev)))
	if severity.Order() == 0 {
		return nil, fmt.Errorf("%w: severity %q (use info|low|medium|high|critical)", ErrBadArg, sev)
	}
	if d.Acc == nil {
		return nil, fmt.Errorf("accumulator not configured")
	}
	file, line := splitLocation(strings.TrimSpace(loc))
	if wf, err := d.lookup(file); err == nil {
		file = wf.Path
	} else if d.CurrentWorkflow != "" && file == "" {
		file = d.CurrentWorkflow
	}
	if msg == "" {
		msg = oneLine(ev, 200)
	}
	added := d.Acc.Add(findings.Finding{
		RuleID:     "llm/" + strings.TrimPrefix(strings.TrimSpace(kind), "llm/"),
		Title:      strings.TrimSpace(kind),
		Severity:   severity,
		Confidence: findings.ConfMedium,
		File:       file,
		Line:       line,
		Message:    strings.TrimSpace(msg),
		Evidence:   strings.TrimSpace(ev),
		Fix:        strings.TrimSpace(fix),
		Source:     "llm",
	})
	if added {
		return map[string]any{"recorded": true}, nil
	}
	return map[string]any{"recorded": false, "reason": "duplicate of an earlier finding"}, nil
}

// splitLocation parses "path:line[:col]" (or "path:job:step") into a path and
// a line number (0 if absent).
func splitLocation(loc string) (string, int) {
	parts := strings.Split(loc, ":")
	if len(parts) == 1 {
		return loc, 0
	}
	if n, err := strconv.Atoi(parts[1]); err == nil {
		return parts[0], n
	}
	return parts[0], 0
}

// ----- helpers --------------------------------------------------------------

// oneLine collapses newlines in s and truncates to maxLen.
func oneLine(s string, maxLen int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

// truncate returns s, possibly with a tail elided. Preserves newlines.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "\n... [truncated]"
}
