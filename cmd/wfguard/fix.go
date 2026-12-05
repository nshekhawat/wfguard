package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/nshekhawat/wfguard/v2/internal/config"
	"github.com/nshekhawat/wfguard/v2/internal/engine"
	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/fix"
	"github.com/nshekhawat/wfguard/v2/internal/harden"
	"github.com/nshekhawat/wfguard/v2/internal/ingest"
	"github.com/nshekhawat/wfguard/v2/internal/llm"
	"github.com/nshekhawat/wfguard/v2/internal/online"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

type fixFlags struct {
	write       bool
	minSeverity string
	only        string
	configPath  string
	offline     bool
	githubURL   string
	trustedOrgs string
	llm         llmFlags
}

func newFixCmd() *cobra.Command {
	f := &fixFlags{}
	cmd := &cobra.Command{
		Use:   "fix [path]",
		Short: "Apply verified, minimal-diff fixes (prints a unified diff unless --write)",
		Long: `Fixes findings deterministically where a safe mechanical rewrite exists:

  unpinned-action / secrets-exposure   pin to a commit SHA with a "# vX.Y.Z" comment (uses the GitHub API)
  artipacked                           add persist-credentials: false to actions/checkout
  expression-injection / input-injection
                                       move ${{ ... }} out of the script into env: and reference the variable

Every edited file is re-parsed and re-scanned; an edit that leaves invalid YAML
or introduces a new medium+ finding is discarded. With --llm, remaining
findings are sent to the configured model, and its rewrite is accepted only if
it passes the same verification and removes at least one finding.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "."
			if len(args) == 1 {
				target = args[0]
			}
			return runFix(cmd.Context(), cmd.OutOrStdout(), target, f)
		},
	}
	fl := cmd.Flags()
	fl.BoolVarP(&f.write, "write", "w", false, "write changes to disk instead of printing a diff")
	fl.StringVar(&f.minSeverity, "min-severity", "medium", "fix findings at or above this severity (use low to pin trusted actions too)")
	fl.StringVar(&f.only, "rules", "", "comma-separated rule IDs to fix (default: all fixable)")
	fl.StringVarP(&f.configPath, "config", "c", "", "policy file (default: .wfguard.yml in the repo)")
	fl.BoolVar(&f.offline, "offline", false, "no GitHub API calls (SHA pinning is skipped)")
	fl.StringVar(&f.githubURL, "github-api-url", envOr("GITHUB_API_URL", ""), "GitHub Enterprise Server API URL")
	fl.StringVar(&f.trustedOrgs, "trusted-org", envOr("WFGUARD_TRUSTED_ORGS", ""), "comma-separated trusted publisher orgs")
	bindLLMFlags(fl, &f.llm)
	return cmd
}

func runFix(ctx context.Context, stdout io.Writer, target string, f *fixFlags) error {
	if ctx == nil {
		ctx = context.Background()
	}
	repo, errs := ingest.ScanDir(target)
	if repo == nil {
		return errs[0]
	}
	for _, e := range errs {
		fmt.Fprintln(os.Stderr, "warning: skipped (parse error):", e)
	}
	cfg, err := config.Load(f.configPath, target)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	minSev, err := findings.ParseSeverity(f.minSeverity)
	if err != nil {
		return err
	}
	var gh *online.Client
	if !f.offline {
		token := firstNonEmpty(os.Getenv("WFGUARD_GITHUB_TOKEN"), os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN"))
		if gh, err = online.New(token, f.githubURL); err != nil {
			return err
		}
	}
	opts := engine.Options{Config: cfg, TrustedOrgs: parseCSV(f.trustedOrgs)}
	scan := func(r *workflow.Repo) []findings.Finding { return engine.Run(ctx, r, "", opts) }

	all := scan(repo)
	engine.Suppress(all, repo, cfg, time.Now(), true)
	only := map[string]bool{}
	for _, id := range parseCSV(f.only) {
		only[id] = true
	}
	var targets []findings.Finding
	for _, x := range findings.Filter(all, minSev, findings.ConfLow) {
		if len(only) == 0 || only[x.RuleID] {
			targets = append(targets, x)
		}
	}

	fo := fix.Options{Verify: scan}
	if gh != nil {
		fo.Resolver = gh
	}
	res := fix.Apply(ctx, repo, targets, fo)

	// Optional LLM pass for whatever the deterministic fixer couldn't handle.
	if f.llm.enabled {
		if err := llmFix(ctx, repo, targets, res, f.llm, scan); err != nil {
			fmt.Fprintln(os.Stderr, "warning: llm fix:", err)
		}
	}

	var patches []harden.FilePatch
	for _, p := range workflow.SortedKeys(res.After) {
		patches = append(patches, harden.FilePatch{Path: p, Before: res.Before[p], After: res.After[p]})
	}
	for _, c := range res.Changes {
		fmt.Fprintf(os.Stderr, "fixed  %s:%d  %-22s %s\n", c.File, c.Line, c.RuleID, c.Desc)
	}
	for _, s := range res.Skipped {
		fmt.Fprintf(os.Stderr, "skip   %s:%d  %-22s %s\n", s.File, s.Line, s.RuleID, s.Reason)
	}
	if len(patches) == 0 {
		fmt.Fprintln(os.Stderr, "no fixes to apply")
		return nil
	}
	if !f.write {
		patch, err := harden.UnifiedPatch(patches)
		if err != nil {
			return err
		}
		fmt.Fprint(stdout, patch)
		fmt.Fprintf(os.Stderr, "\n%d file(s) would change; re-run with --write to apply (or pipe to `git apply`)\n", len(patches))
		return nil
	}
	for _, p := range patches {
		full := filepath.Join(target, p.Path)
		info, err := os.Stat(full)
		if err != nil {
			return err
		}
		if err := os.WriteFile(full, []byte(p.After), info.Mode().Perm()); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "wrote %d file(s)\n", len(patches))
	return nil
}

// llmFix asks the model to fix remaining findings file by file and keeps a
// rewrite only if it parses, introduces no new medium+ finding, and removes
// at least one targeted finding.
func llmFix(ctx context.Context, repo *workflow.Repo, targets []findings.Finding, res *fix.Result, lf llmFlags, scan func(*workflow.Repo) []findings.Finding) error {
	spec, model, err := lf.spec()
	if err != nil {
		return err
	}
	gen, err := llm.NewGenerator(ctx, spec)
	if err != nil {
		return err
	}
	fixer := llm.NewFixer(gen, model)

	fixedLines := map[string]bool{}
	for _, c := range res.Changes {
		fixedLines[fmt.Sprintf("%s:%d", c.File, c.Line)] = true
	}
	byFile := map[string][]findings.Finding{}
	for _, t := range targets {
		if !fixedLines[fmt.Sprintf("%s:%d", t.File, t.Line)] {
			byFile[t.File] = append(byFile[t.File], t)
		}
	}
	files := workflow.SortedKeys(byFile)
	sort.Strings(files)
	for _, path := range files {
		wf := repo.File(path)
		if wf == nil {
			continue
		}
		src := strings.Join(wf.Lines, "\n")
		if cur, ok := res.After[path]; ok {
			src = cur
		}
		out, err := fixer.Propose(ctx, llm.FixRequest{Path: path, Source: src, Findings: byFile[path]})
		if err != nil || out.Fixed == "" {
			res.Skipped = append(res.Skipped, fix.Skip{RuleID: "llm", File: path, Reason: fmt.Sprintf("model produced no fix (%v %s)", err, out.Note)})
			continue
		}
		nwf, err := workflow.Parse(path, []byte(out.Fixed), wf.Kind)
		if err != nil {
			res.Skipped = append(res.Skipped, fix.Skip{RuleID: "llm", File: path, Reason: "model output is not valid YAML"})
			continue
		}
		patched := *repo
		patched.Workflows = swap(repo.Workflows, wf, nwf)
		patched.Actions = swap(repo.Actions, wf, nwf)
		before, after := countFile(scan(repo), path), countFile(scan(&patched), path)
		if after.medPlus > before.medPlus || after.total >= before.total {
			res.Skipped = append(res.Skipped, fix.Skip{RuleID: "llm", File: path, Reason: "model rewrite rejected by verification (no improvement or new findings)"})
			continue
		}
		if _, ok := res.Before[path]; !ok {
			res.Before[path] = strings.Join(wf.Lines, "\n")
		}
		res.After[path] = out.Fixed
		res.Changes = append(res.Changes, fix.Change{RuleID: "llm", File: path, Desc: fmt.Sprintf("model rewrite verified: %d → %d findings", before.total, after.total)})
	}
	return nil
}

type fileCount struct{ total, medPlus int }

func countFile(fs []findings.Finding, path string) fileCount {
	var c fileCount
	for _, f := range fs {
		if f.File != path {
			continue
		}
		c.total++
		if f.Severity.Order() >= findings.Medium.Order() {
			c.medPlus++
		}
	}
	return c
}

func swap(list []*workflow.Workflow, old, nw *workflow.Workflow) []*workflow.Workflow {
	out := make([]*workflow.Workflow, len(list))
	for i, w := range list {
		out[i] = w
		if w == old {
			out[i] = nw
		}
	}
	return out
}
