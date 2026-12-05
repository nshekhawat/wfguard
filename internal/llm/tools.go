package llm

// ToolDecls returns the function-calling declarations the agent
// exposes. The shape is backend-neutral; gemini.go and openai.go translate
// to their respective schemas at request time.
//
// Design rule (DESIGN.md §6): submit_finding is the ONLY way the agent
// records output. Anything the model says outside of a tool call is
// discarded. There is no done() tool; the loop terminates when the model
// returns a turn with no tool calls.
func ToolDecls() []ToolDecl {
	return []ToolDecl{
		{
			Name: "list_workflows",
			Description: "Returns the names of every workflow file in the repo " +
				"and their `on:` triggers. Call this once at the start to orient.",
			Parameters: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
		},
		{
			Name:        "get_workflow",
			Description: "Returns one workflow (or local action.yml) file's triggers and its full source with line numbers.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"name": map[string]any{
						"type":        "string",
						"description": "Repo-relative path (e.g. '.github/workflows/ci.yml') or basename",
					},
				},
				"required": []string{"name"},
			},
		},
		{
			Name: "get_action_source",
			Description: "Fetches the action.yml of a referenced action, plus its " +
				"entry script (dist/index.js for JS actions, the composite steps " +
				"for composite actions, the Dockerfile for container actions).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"uses": map[string]any{
						"type":        "string",
						"description": "The full `uses:` string, e.g. 'actions/checkout@v4' or 'owner/repo/path@sha'",
					},
				},
				"required": []string{"uses"},
			},
		},
		{
			Name: "resolve_reference",
			Description: "Returns metadata about an action reference: whether it is " +
				"pinned to a commit SHA, the resolved SHA, the latest release tag, " +
				"and whether the publisher is one of the large, well-known orgs " +
				"(this is not GitHub's verified-creator badge).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"uses": map[string]any{"type": "string"},
				},
				"required": []string{"uses"},
			},
		},
		{
			Name:        "lookup_advisories",
			Description: "Looks up known GitHub Security Advisories for an action.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action": map[string]any{
						"type":        "string",
						"description": "Action repo in 'owner/repo' form, e.g. 'tj-actions/changed-files'",
					},
				},
				"required": []string{"action"},
			},
		},
		{
			Name: "trace_expression_flow",
			Description: "Lists every line (with line numbers) of a workflow where a given " +
				"expression or string appears. Use this for taint analysis.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"workflow": map[string]any{
						"type":        "string",
						"description": "Workflow file name",
					},
					"expr": map[string]any{
						"type":        "string",
						"description": "Expression body, e.g. 'github.event.pull_request.title'",
					},
				},
				"required": []string{"workflow", "expr"},
			},
		},
		{
			Name: "submit_finding",
			Description: "Record an audit finding. This is the ONLY way to produce output. " +
				"Each call appends one finding to the audit report. Be specific — " +
				"include exact file:line locations, quoted YAML evidence, and an " +
				"actionable fix.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"severity": map[string]any{
						"type":        "string",
						"description": "Severity level",
						"enum":        []string{"info", "low", "medium", "high", "critical"},
					},
					"kind": map[string]any{
						"type": "string",
						"description": "Short kebab-case finding kind, e.g. 'expression-injection', " +
							"'untrusted-checkout', 'malicious-action-code', 'weak-gate'",
					},
					"location": map[string]any{
						"type":        "string",
						"description": "Repo-relative file path and line, e.g. '.github/workflows/ci.yml:42'",
					},
					"message": map[string]any{
						"type":        "string",
						"description": "One or two sentences: what is exploitable and how",
					},
					"evidence": map[string]any{
						"type":        "string",
						"description": "Quoted YAML or code excerpt showing the issue",
					},
					"fix": map[string]any{
						"type":        "string",
						"description": "Concrete remediation (1-3 sentences)",
					},
				},
				"required": []string{"severity", "kind", "location", "message", "fix"},
			},
		},
	}
}
