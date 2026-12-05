package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/nshekhawat/wfguard/v2/internal/advisory"
	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/llm"
	"github.com/nshekhawat/wfguard/v2/internal/online"
	"github.com/nshekhawat/wfguard/v2/internal/resolver"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// llmFlags configure the optional LLM features. The LLM never runs unless
// --llm is passed: the default experience is fully deterministic and makes
// no calls to any model provider.
type llmFlags struct {
	enabled  bool
	backend  string
	model    string
	baseURL  string
	apiKey   string
	maxSteps int
}

func bindLLMFlags(fl *pflag.FlagSet, f *llmFlags) {
	fl.BoolVar(&f.enabled, "llm", false, "opt in to the LLM pass (sends workflow source to the configured model provider)")
	fl.StringVar(&f.backend, "llm-backend", "", "LLM backend: openai (any OpenAI-compatible API: OpenAI, Azure gateways, vLLM, Ollama, LM Studio) | gemini. Default $WFGUARD_LLM_BACKEND or openai")
	fl.StringVar(&f.model, "llm-model", "", "model id (default $WFGUARD_LLM_MODEL)")
	fl.StringVar(&f.baseURL, "llm-base-url", "", "OpenAI-compatible base URL incl. /v1 (default $WFGUARD_LLM_BASE_URL or "+llm.DefaultOpenAIBaseURL+")")
	// The key is deliberately not given an env-derived default: cobra would print it in --help.
	fl.StringVar(&f.apiKey, "llm-api-key", "", "API key (default $WFGUARD_LLM_API_KEY, $OPENAI_API_KEY or $GEMINI_API_KEY)")
	fl.IntVar(&f.maxSteps, "llm-max-steps", 15, "max agent tool-use iterations per trigger surface")
}

func (f llmFlags) spec() (llm.GeneratorSpec, string, error) {
	backend := firstNonEmpty(f.backend, os.Getenv("WFGUARD_LLM_BACKEND"), os.Getenv("WFGUARD_BACKEND"), string(llm.BackendOpenAI))
	model := firstNonEmpty(f.model, os.Getenv("WFGUARD_LLM_MODEL"), os.Getenv("WFGUARD_MODEL"))
	if model == "" {
		return llm.GeneratorSpec{}, "", fmt.Errorf("no model configured: pass --llm-model or set WFGUARD_LLM_MODEL")
	}
	spec := llm.GeneratorSpec{
		Backend:       llm.Backend(backend),
		OpenAIBaseURL: firstNonEmpty(f.baseURL, os.Getenv("WFGUARD_LLM_BASE_URL"), os.Getenv("WFGUARD_OPENAI_BASE_URL"), llm.DefaultOpenAIBaseURL),
		OpenAIAPIKey:  firstNonEmpty(f.apiKey, os.Getenv("WFGUARD_LLM_API_KEY"), os.Getenv("OPENAI_API_KEY")),
		GeminiAPIKey:  firstNonEmpty(f.apiKey, os.Getenv("WFGUARD_LLM_API_KEY"), os.Getenv("GEMINI_API_KEY")),
	}
	return spec, model, nil
}

// runAgentPass runs one agent session per (workflow, trigger) surface and
// returns the findings the model submitted.
func runAgentPass(ctx context.Context, repo *workflow.Repo, prior []findings.Finding, f llmFlags, gh *online.Client, db *advisory.DB) ([]findings.Finding, error) {
	spec, model, err := f.spec()
	if err != nil {
		return nil, err
	}
	gen, err := llm.NewGenerator(ctx, spec)
	if err != nil {
		return nil, err
	}
	token := firstNonEmpty(os.Getenv("WFGUARD_GITHUB_TOKEN"), os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN"))
	res := resolver.NewGitHubResolver(resolver.NewAuthedClient(token), resolver.NewCache(""))

	wfMap := map[string]*workflow.Workflow{}
	for _, wf := range repo.All() {
		wfMap[wf.Path] = wf
	}
	acc := findings.NewAccumulator()
	d := &llm.AuditDispatcher{Workflows: wfMap, Resolver: res, Compromised: db, Acc: acc}
	if gh != nil {
		d.Advisories = gh.Advisories
	}
	agent := llm.NewAgent(gen, d, model, llm.SystemPrompt)
	agent.MaxSteps = f.maxSteps

	byFile := map[string][]findings.Finding{}
	for _, p := range prior {
		byFile[p.File] = append(byFile[p.File], p)
	}
	for _, wf := range repo.Workflows {
		triggers := wf.On.Names()
		if len(triggers) == 0 {
			triggers = []string{""}
		}
		for _, trig := range triggers {
			d.CurrentWorkflow = wf.Path
			slog.Info("llm surface", "wf", wf.Path, "trigger", trig)
			in := llm.BuildSurfaceInput(llm.SurfaceInput{Workflow: wf, Trigger: trig, Suspicions: byFile[wf.Path]})
			if err := agent.Run(ctx, in); err != nil {
				slog.Warn("llm surface failed", "wf", wf.Path, "trigger", trig, "err", err)
			}
		}
	}
	return acc.All(), nil
}

func newLLMCheckCmd() *cobra.Command {
	f := &llmFlags{}
	cmd := &cobra.Command{
		Use:   "llm-check",
		Short: "Verify the optional LLM backend is reachable",
		RunE: func(cmd *cobra.Command, _ []string) error {
			spec, model, err := f.spec()
			if err != nil {
				return err
			}
			gen, err := llm.NewGenerator(cmd.Context(), spec)
			if err != nil {
				return err
			}
			resp, err := gen.Generate(cmd.Context(), llm.GenerateRequest{
				Model:   model,
				History: []llm.Turn{{Role: llm.RoleUser, Text: "Reply with exactly: wfguard OK"}},
			})
			if err != nil {
				return fmt.Errorf("generate: %w", err)
			}
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, "backend:", spec.Backend)
			if spec.Backend == llm.BackendOpenAI {
				fmt.Fprintln(out, "endpoint:", spec.OpenAIBaseURL)
			}
			fmt.Fprintln(out, "model:  ", model)
			fmt.Fprintln(out, "reply:  ", strings.TrimSpace(resp.Text))
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringVar(&f.backend, "llm-backend", "", "LLM backend: openai | gemini")
	fl.StringVar(&f.model, "llm-model", "", "model id")
	fl.StringVar(&f.baseURL, "llm-base-url", "", "OpenAI-compatible base URL")
	fl.StringVar(&f.apiKey, "llm-api-key", "", "API key")
	return cmd
}
