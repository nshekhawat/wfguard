// Command wfguard audits GitHub Actions workflows for supply-chain and CI/CD
// attack patterns.
//
//	wfguard scan [path | owner/repo]   audit a local checkout, a remote repo, or --org
//	wfguard fix  [path]                apply verified, minimal-diff fixes
//	wfguard rules [id]                 list rules / show documentation
//	wfguard init                       write a starter .wfguard.yml
//	wfguard llm-check                  verify the optional LLM backend
//	wfguard version
package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"strings"

	"github.com/spf13/cobra"

	"github.com/nshekhawat/wfguard/v2/internal/envfile"
	"github.com/nshekhawat/wfguard/v2/internal/report"
)

// version is overridden at build time: -ldflags "-X main.version=v2.0.0".
var version = ""

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

// errFindings signals "scan succeeded but policy failed" (exit 1).
var errFindings = errors.New("findings at or above the fail-on threshold")

func main() {
	// .env is a developer convenience; it never overrides the real environment.
	if err := envfile.Load(".env"); err != nil {
		fmt.Fprintf(os.Stderr, "warning: failed to read .env: %v\n", err)
	}
	configureLogging()
	report.Version = resolveVersion()

	root := &cobra.Command{
		Use:           "wfguard",
		Short:         "GitHub Actions security scanner: find exploitable workflow risks and fix them",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       report.Version,
	}
	root.AddCommand(newScanCmd(), newFixCmd(), newRulesCmd(), newInitCmd(), newLLMCheckCmd(), newVersionCmd())

	if err := root.Execute(); err != nil {
		if errors.Is(err, errFindings) {
			os.Exit(exitFindings)
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(exitError)
	}
	os.Exit(exitOK)
}

func resolveVersion() string {
	if version != "" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version",
		Run:   func(cmd *cobra.Command, _ []string) { fmt.Fprintln(cmd.OutOrStdout(), "wfguard", report.Version) },
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// parseCSV splits a comma-separated string into trimmed, non-empty values.
func parseCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func configureLogging() {
	lvl := slog.LevelWarn
	switch strings.ToLower(os.Getenv("WFGUARD_LOG_LEVEL")) {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "error":
		lvl = slog.LevelError
	}
	h := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: lvl,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	})
	slog.SetDefault(slog.New(h))
}
