package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/nshekhawat/wfguard/v2/internal/advisory"
	"github.com/nshekhawat/wfguard/v2/internal/config"
	"github.com/nshekhawat/wfguard/v2/internal/engine"
	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/ingest"
	"github.com/nshekhawat/wfguard/v2/internal/inventory"
	"github.com/nshekhawat/wfguard/v2/internal/online"
	"github.com/nshekhawat/wfguard/v2/internal/posture"
	"github.com/nshekhawat/wfguard/v2/internal/report"
	"github.com/nshekhawat/wfguard/v2/internal/rules"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// scanFlags groups everything `scan` binds.
type scanFlags struct {
	format          string
	output          string
	configPath      string
	minSeverity     string
	minConfidence   string
	failOn          string
	baseline        string
	writeBaseline   string
	sarifSuppressed bool
	only            string
	disable         string
	trustedOrgs     string
	compromisedDB   string

	onlineMode bool
	offline    bool
	githubURL  string

	org             string
	ref             string
	includeArchived bool
	includeForks    bool
	repoFilter      string
	concurrency     int
	posture         bool

	llm llmFlags
}

func newScanCmd() *cobra.Command {
	f := &scanFlags{}
	cmd := &cobra.Command{
		Use:   "scan [path | owner/repo]",
		Short: "Audit GitHub Actions workflows in a local checkout, a remote repository, or an organization",
		Example: `  wfguard scan .                                # local checkout
  wfguard scan octo/repo --format sarif -o wfguard.sarif
  wfguard scan --org my-org --posture --format html -o org-report.html
  wfguard scan . --write-baseline .wfguard-baseline.json   # accept today's findings
  wfguard scan . --baseline .wfguard-baseline.json         # fail only on new ones`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "."
			if len(args) == 1 {
				target = args[0]
			}
			return runScan(cmd.Context(), cmd.OutOrStdout(), target, f)
		},
	}
	fl := cmd.Flags()
	fl.StringVarP(&f.format, "format", "f", "", "output format(s), comma-separated: terminal|markdown|json|sarif|html|github (default terminal on a TTY, else markdown; terminal and github always print to stdout)")
	fl.StringVarP(&f.output, "output", "o", "", "output file; with several formats, a base name that gets each format's extension")
	fl.StringVarP(&f.configPath, "config", "c", "", "policy file (default: .wfguard.yml in the scanned repo, if present)")
	fl.StringVar(&f.minSeverity, "min-severity", "", "report findings at or above: critical|high|medium|low|info (default high)")
	fl.StringVar(&f.minConfidence, "min-confidence", "", "report findings at or above: high|medium|low (default medium)")
	fl.StringVar(&f.failOn, "fail-on", "", "exit 1 when a reported finding is at or above this severity, or 'none' (default: --min-severity)")
	fl.StringVar(&f.baseline, "baseline", "", "suppress findings recorded in this baseline file (report only new ones)")
	fl.BoolVar(&f.sarifSuppressed, "sarif-include-suppressed", false, "include suppressed findings in SARIF, marked with `suppressions` (GitHub code scanning ignores that property and would open alerts for them)")
	fl.StringVar(&f.writeBaseline, "write-baseline", "", "write all current findings to this baseline file and exit 0")
	fl.StringVar(&f.only, "rules", "", "comma-separated rule IDs to run (default: all)")
	fl.StringVar(&f.disable, "disable", "", "comma-separated rule IDs to skip")
	fl.StringVar(&f.trustedOrgs, "trusted-org", envOr("WFGUARD_TRUSTED_ORGS", ""), "comma-separated GitHub orgs treated as trusted action publishers (also $WFGUARD_TRUSTED_ORGS)")
	fl.StringVar(&f.compromisedDB, "compromised-db", "", "extra JSON file of compromised actions (private threat intel), same schema as the built-in list")
	fl.BoolVar(&f.onlineMode, "online", false, "enable GitHub API checks (advisories, impostor commits, repojacking); default: on when GITHUB_TOKEN is set")
	fl.BoolVar(&f.offline, "offline", false, "never call the GitHub API (local scans only)")
	fl.StringVar(&f.githubURL, "github-api-url", envOr("GITHUB_API_URL", ""), "GitHub Enterprise Server API URL, e.g. https://ghe.example.com/api/v3/")
	fl.StringVar(&f.org, "org", "", "scan every repository of this organization (or user)")
	fl.StringVar(&f.ref, "ref", "", "branch/tag/SHA to scan for remote repositories (default: default branch)")
	fl.BoolVar(&f.includeArchived, "include-archived", false, "org scans: include archived repositories")
	fl.BoolVar(&f.includeForks, "include-forks", false, "org scans: include forks")
	fl.StringVar(&f.repoFilter, "repo-filter", "", "org scans: only repositories whose name matches this regexp")
	fl.IntVar(&f.concurrency, "concurrency", 6, "org scans: repositories fetched in parallel")
	fl.BoolVar(&f.posture, "posture", false, "remote/org scans: also check org & repo security settings (needs admin read access)")
	bindLLMFlags(fl, &f.llm)
	return cmd
}

type scanTarget struct {
	name string
	repo *workflow.Repo
	// remote info (nil for local)
	remote *online.RemoteRepo
	errs   []error
}

var repoSlugRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func runScan(ctx context.Context, stdout io.Writer, target string, f *scanFlags) error {
	if ctx == nil {
		ctx = context.Background()
	}
	formats, err := parseFormats(f.format, f.output, stdout)
	if err != nil {
		return err
	}

	isLocal := f.org == ""
	if isLocal {
		if st, err := os.Stat(target); err != nil || !st.IsDir() {
			if !repoSlugRe.MatchString(target) {
				return fmt.Errorf("%s: not a directory or owner/repo", target)
			}
			isLocal = false
		}
	}

	// Config: local scans read .wfguard.yml from the repo; remote scans only
	// via --config (a remote repo's own config is not trusted to silence it).
	cfgRoot := ""
	if isLocal && f.org == "" {
		cfgRoot = target
	}
	cfg, err := config.Load(f.configPath, cfgRoot)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	minSev, minConf, failOn, err := thresholds(f, cfg)
	if err != nil {
		return err
	}

	db := advisory.Builtin()
	for _, p := range []string{cfg.CompromisedDB, f.compromisedDB} {
		if p != "" {
			if err := db.LoadFile(p); err != nil {
				return fmt.Errorf("compromised db: %w", err)
			}
		}
	}

	token := firstNonEmpty(os.Getenv("WFGUARD_GITHUB_TOKEN"), os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN"))
	useOnline := !f.offline && (f.onlineMode || token != "" || !isLocal)
	if f.offline && !isLocal {
		return fmt.Errorf("--offline cannot be used with remote or org scans")
	}
	var gh *online.Client
	if useOnline {
		if gh, err = online.New(token, f.githubURL); err != nil {
			return err
		}
	}

	opts := engine.Options{
		Config:      cfg,
		TrustedOrgs: parseCSV(f.trustedOrgs),
		Compromised: db,
		Only:        parseCSV(f.only),
		Disable:     parseCSV(f.disable),
	}
	if gh != nil {
		opts.Online = gh
	}
	if err := validateRuleIDs(opts.Only, opts.Disable); err != nil {
		return err
	}

	// ---- collect targets --------------------------------------------------
	var targets []*scanTarget
	var postureChecks []posture.Check
	displayName := target
	switch {
	case f.org != "":
		displayName = "org " + f.org
		targets, err = fetchOrg(ctx, gh, f)
		if err != nil {
			return err
		}
		if f.posture {
			postureChecks = append(postureChecks, (&posture.Checker{Client: gh.GH}).Org(ctx, f.org)...)
		}
	case isLocal:
		repo, errs := ingest.ScanDir(target)
		if repo == nil {
			return errs[0]
		}
		abs, _ := filepath.Abs(target)
		displayName = filepath.Base(abs)
		targets = []*scanTarget{{name: displayName, repo: repo, errs: errs}}
	default:
		rr, err := gh.FetchRepo(ctx, target, f.ref)
		if err != nil {
			return err
		}
		repo, errs := ingest.Load(rr.FS, rr.FullName)
		repo.Owner, _, _ = strings.Cut(rr.FullName, "/")
		displayName = rr.FullName
		targets = []*scanTarget{{name: rr.FullName, repo: repo, remote: rr, errs: errs}}
	}

	var prefetchErr error
	if gh != nil {
		var repos []string
		for _, t := range targets {
			for _, wf := range t.repo.All() {
				for _, j := range wf.Jobs {
					repos = append(repos, workflow.ActionRepo(j.Uses))
					for _, st := range j.Steps {
						repos = append(repos, workflow.ActionRepo(st.Uses))
					}
				}
			}
		}
		prefetchErr = gh.PrefetchAdvisories(ctx, nonEmpty(repos))
	}

	multi := len(targets) > 1 || f.org != ""
	var all []findings.Finding
	var warnings []string
	if prefetchErr != nil {
		warnings = append(warnings, "GitHub API unavailable, online checks are incomplete: "+prefetchErr.Error())
	}
	parseErrs := 0
	files := 0
	inv := inventory.NewBuilder()
	var bl *config.Baseline
	if f.baseline != "" {
		if bl, err = config.LoadBaseline(f.baseline); err != nil {
			return fmt.Errorf("baseline: %w", err)
		}
	}
	for _, t := range targets {
		for _, e := range t.errs {
			parseErrs++
			warnings = append(warnings, prefix(multi, t.name, "parse error (file not scanned): "+e.Error()))
		}
		if t.remote != nil && t.remote.Truncated {
			warnings = append(warnings, prefix(multi, t.name, "repository tree is too large to list fully; workflows were scanned, nested action.yml files may be missing"))
		}
		files += len(t.repo.All())
		repoName := ""
		if multi {
			repoName = t.name
		}
		inv.Add(t.repo, repoName)
		opts.Warn = func(w string) { warnings = append(warnings, prefix(multi, t.name, w)) }
		fs := engine.Run(ctx, t.repo, repoName, opts)
		// Inline ignore comments are honoured only for local checkouts: a
		// remote repository must not be able to silence its own findings.
		for _, w := range engine.Suppress(fs, t.repo, cfg, time.Now(), t.remote == nil) {
			warnings = append(warnings, prefix(multi, t.name, w))
		}
		all = append(all, fs...)
		if f.posture && t.remote != nil {
			owner, name, _ := strings.Cut(t.remote.FullName, "/")
			postureChecks = append(postureChecks, (&posture.Checker{Client: gh.GH}).Repo(ctx, owner, name, t.remote.DefaultBranch,
				t.repo.Files[".github/workflows/actions.lock"], hasCodeowners(t.repo))...)
		}
	}
	if f.posture && isLocal {
		warnings = append(warnings, "--posture needs a remote target (owner/repo or --org); skipped")
	}
	if len(targets) == 1 && len(targets[0].repo.All()) == 0 {
		warnings = append(warnings, "no workflows or actions found under "+target)
	}

	// ---- optional LLM pass (adds findings; never removes) ----------------------
	if f.llm.enabled {
		for _, t := range targets {
			llmFindings, err := runAgentPass(ctx, t.repo, all, f.llm, gh, db)
			if err != nil {
				warnings = append(warnings, "llm pass: "+err.Error())
			}
			// Suppressions apply to LLM findings too.
			engine.Suppress(llmFindings, t.repo, cfg, time.Now(), t.remote == nil)
			all = append(all, llmFindings...)
		}
	}
	if bl != nil {
		if stale := bl.Apply(all); stale > 0 {
			warnings = append(warnings, fmt.Sprintf("%d baseline entr%s no longer match (fixed?); regenerate the baseline", stale, map[bool]string{true: "y", false: "ies"}[stale == 1]))
		}
	}
	findings.Sort(all)

	if f.writeBaseline != "" {
		b := config.NewBaseline(all, time.Now())
		if err := b.Write(f.writeBaseline); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %d findings to baseline %s\n", len(b.Findings), f.writeBaseline)
		return nil
	}

	visible := findings.Filter(all, minSev, minConf)
	res := &report.Result{
		Target:        displayName,
		Repos:         len(targets),
		Files:         files,
		All:           all,
		Visible:       visible,
		MinSeverity:   minSev,
		MinConfidence: minConf,
		FailOn:        failOn,
		Online:        gh != nil,
		Warnings:      dedupe(warnings),
		Inventory:     inv.Build(),
		Posture:       postureChecks,

		SARIFIncludeSuppressed: f.sarifSuppressed,
	}
	if failOn != "" {
		for _, x := range visible {
			if x.Severity.Order() >= failOn.Order() {
				res.Failed = true
				break
			}
		}
	}
	if err := writeOutputs(formats, f.output, stdout, res); err != nil {
		return err
	}
	if res.Failed {
		return errFindings
	}
	// A file that could not be parsed was not scanned. Passing silently
	// would let a broken (or deliberately malformed) workflow hide findings.
	if parseErrs > 0 && failOn != "" {
		return fmt.Errorf("%d file(s) could not be parsed and were not scanned (see warnings); use --fail-on none to ignore", parseErrs)
	}
	return nil
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func nonEmpty(xs []string) []string {
	var out []string
	for _, x := range xs {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func hasCodeowners(r *workflow.Repo) bool {
	return r.Files[".github/CODEOWNERS"] || r.Files["CODEOWNERS"] || r.Files["docs/CODEOWNERS"]
}

func prefix(multi bool, name, s string) string {
	if multi {
		return name + ": " + s
	}
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// thresholds resolves flag > config > default.
func thresholds(f *scanFlags, cfg *config.Config) (findings.Severity, findings.Confidence, findings.Severity, error) {
	ms := firstNonEmpty(f.minSeverity, cfg.MinSeverity, "high")
	mc := firstNonEmpty(f.minConfidence, cfg.MinConfidence, "medium")
	minSev, err := findings.ParseSeverity(ms)
	if err != nil {
		return "", "", "", fmt.Errorf("--min-severity: %w", err)
	}
	minConf, err := findings.ParseConfidence(mc)
	if err != nil {
		return "", "", "", fmt.Errorf("--min-confidence: %w", err)
	}
	fo := firstNonEmpty(f.failOn, cfg.FailOn, string(minSev))
	if strings.EqualFold(fo, "none") {
		return minSev, minConf, "", nil
	}
	failOn, err := findings.ParseSeverity(fo)
	if err != nil {
		return "", "", "", fmt.Errorf("--fail-on: %w", err)
	}
	return minSev, minConf, failOn, nil
}

func validateRuleIDs(lists ...[]string) error {
	for _, l := range lists {
		for _, id := range l {
			if rules.ByID(id) == nil {
				return fmt.Errorf("unknown rule %q (see `wfguard rules`)", id)
			}
		}
	}
	return nil
}

// fetchOrg lists and downloads an organization's repositories concurrently.
func fetchOrg(ctx context.Context, gh *online.Client, f *scanFlags) ([]*scanTarget, error) {
	repos, err := gh.ListRepos(ctx, f.org)
	if err != nil {
		return nil, fmt.Errorf("list repositories of %s: %w", f.org, err)
	}
	var filter *regexp.Regexp
	if f.repoFilter != "" {
		if filter, err = regexp.Compile(f.repoFilter); err != nil {
			return nil, fmt.Errorf("--repo-filter: %w", err)
		}
	}
	var todo []online.RepoSummary
	for _, r := range repos {
		if (r.Archived && !f.includeArchived) || (r.Fork && !f.includeForks) {
			continue
		}
		if filter != nil && !filter.MatchString(r.FullName) {
			continue
		}
		todo = append(todo, r)
	}
	n := f.concurrency
	if n < 1 {
		n = 1
	}
	out := make([]*scanTarget, len(todo))
	sem := make(chan struct{}, n)
	var wg sync.WaitGroup
	for i, r := range todo {
		wg.Add(1)
		go func(i int, r online.RepoSummary) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			slog.Info("fetch", "repo", r.FullName)
			rr, err := gh.FetchRepo(ctx, r.FullName, "")
			if err != nil {
				out[i] = &scanTarget{name: r.FullName, repo: &workflow.Repo{Name: r.FullName, Files: map[string]bool{}}, errs: []error{err}}
				return
			}
			repo, errs := ingest.Load(rr.FS, rr.FullName)
			repo.Owner, _, _ = strings.Cut(rr.FullName, "/")
			out[i] = &scanTarget{name: rr.FullName, repo: repo, remote: rr, errs: errs}
		}(i, r)
	}
	wg.Wait()
	sort.Slice(out, func(a, b int) bool { return out[a].name < out[b].name })
	return out, nil
}

// ---- output ----------------------------------------------------------------

func parseFormats(spec, output string, stdout io.Writer) ([]string, error) {
	if spec == "" {
		if output == "" && isTTY(stdout) {
			return []string{"terminal"}, nil
		}
		if output != "" {
			ext := strings.TrimPrefix(filepath.Ext(output), ".")
			switch ext {
			case "sarif", "json", "html":
				return []string{ext}, nil
			}
		}
		return []string{"markdown"}, nil
	}
	fs := parseCSV(spec)
	for i, f := range fs {
		if f == "md" {
			fs[i] = "markdown"
		}
		ok := false
		for _, k := range report.Formats {
			if fs[i] == k {
				ok = true
			}
		}
		if !ok {
			return nil, fmt.Errorf("unknown format %q (want %s)", f, strings.Join(report.Formats, "|"))
		}
	}
	if len(fs) > 1 && output == "" {
		return nil, fmt.Errorf("several formats need --output (a base name)")
	}
	return fs, nil
}

func writeOutputs(formats []string, output string, stdout io.Writer, res *report.Result) error {
	for _, format := range formats {
		// With several formats, the human-facing ones (terminal, GitHub
		// annotations) still go to stdout; the rest are written to files.
		if output == "" || len(formats) > 1 && (format == "terminal" || format == "github") {
			if err := report.Write(stdout, format, res, isTTY(stdout)); err != nil {
				return err
			}
			continue
		}
		path := output
		if fileFormats(formats) > 1 {
			path = strings.TrimSuffix(output, filepath.Ext(output)) + report.Extension(format)
		}
		fh, err := os.Create(path)
		if err != nil {
			return err
		}
		if err := report.Write(fh, format, res, false); err != nil {
			fh.Close()
			return err
		}
		if err := fh.Close(); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "wrote %s report: %s (%d findings)\n", format, path, len(res.Visible))
	}
	return nil
}

// fileFormats counts the formats written to files when -o is given.
func fileFormats(formats []string) int {
	n := 0
	for _, f := range formats {
		if f != "terminal" && f != "github" {
			n++
		}
	}
	return n
}

func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && report.IsTerminal(f)
}
