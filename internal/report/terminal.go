package report

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
)

// TerminalOptions configures the human-friendly terminal renderer.
//
// The renderer is intentionally a different output path from WriteMarkdown:
// markdown is the on-disk / piped format (machine-friendly, stable);
// terminal is what a user sees when they run `wfguard scan` interactively.
// Two renderers, one source of truth (Finding).
type TerminalOptions struct {
	Color bool // emit ANSI escapes; pass false for redirects, file output, or NO_COLOR
	Width int  // terminal width in columns; 0 falls back to 80
}

// IsTerminal reports whether f is a character device (TTY). Returns false
// when the user opted out of color via the NO_COLOR convention.
//
// Works on the wfguard-supported platforms (Darwin/Linux). No external
// dependency — we just stat the fd and check ModeCharDevice.
func IsTerminal(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if f == nil {
		return false
	}
	stat, err := f.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) != 0
}

// WriteTerminal renders a compact, colored report for interactive use.
func WriteTerminal(w io.Writer, r *Result, opts TerminalOptions) error {
	width := opts.Width
	if width <= 0 {
		width = 100
	}
	if width > 120 {
		width = 120
	}
	p := palette{enabled: opts.Color}
	rule := strings.Repeat("─", width)
	fs := r.Visible

	scope := fmt.Sprintf("%d file%s", r.Files, plural(r.Files))
	if r.Repos > 1 {
		scope = fmt.Sprintf("%d repositories · %s", r.Repos, scope)
	}
	mode := "offline"
	if r.Online {
		mode = "online"
	}

	fmt.Fprintln(w, p.dim(rule))
	if len(fs) == 0 {
		fmt.Fprintf(w, "  wfguard · %s · %s · %s\n", r.Target, scope, p.green("no findings"))
	} else {
		fmt.Fprintf(w, "  wfguard · %s · %s · %d finding%s %s\n", r.Target, scope,
			len(fs), plural(len(fs)), formatCountSummary(Counts(fs), p))
	}
	var notes []string
	if h := r.Hidden(); h > 0 {
		notes = append(notes, fmt.Sprintf("%d below threshold (severity ≥ %s, confidence ≥ %s)", h, r.MinSeverity, r.MinConfidence))
	}
	if s := r.Suppressed(); s > 0 {
		notes = append(notes, fmt.Sprintf("%d suppressed", s))
	}
	notes = append(notes, mode)
	fmt.Fprintf(w, "  %s\n", p.dim(strings.Join(notes, " · ")))
	fmt.Fprintln(w, p.dim(rule))

	for _, f := range fs {
		fmt.Fprintln(w)
		writeFinding(w, f, width, p)
	}
	if len(fs) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, p.dim(rule))
	}
	for _, warn := range r.Warnings {
		fmt.Fprintf(w, "  %s %s\n", p.yellow("warning:"), warn)
	}
	if r.Failed {
		fmt.Fprintf(w, "  %s\n", p.red(fmt.Sprintf("failing: findings at or above --fail-on %s (exit 1)", r.FailOn)))
	}
	if len(fs) > 0 || len(r.Warnings) > 0 || r.Failed {
		fmt.Fprintln(w, p.dim("  Rule docs: wfguard rules <id> · machine output: --format json|sarif|markdown|html|github"))
		fmt.Fprintln(w, p.dim(rule))
	}
	return nil
}

// writeFinding renders one finding block.
func writeFinding(w io.Writer, f findings.Finding, width int, p palette) {
	sevTag := p.severity(f.Severity, fmt.Sprintf(" %-8s ", strings.ToUpper(string(f.Severity))))
	head := p.bold(f.RuleID)
	if f.Confidence != findings.ConfHigh {
		head += " " + p.dim("("+string(f.Confidence)+" confidence)")
	}
	if f.Source != "rules" && f.Source != "" {
		head += " " + p.dim("["+f.Source+"]")
	}
	fmt.Fprintf(w, "%s  %s\n", sevTag, head)
	loc := f.Location()
	if f.Repo != "" {
		loc = f.Repo + ": " + loc
	}
	logical := []string{}
	if f.Job != "" {
		logical = append(logical, f.Job)
	}
	if f.Step != "" {
		logical = append(logical, f.Step)
	}
	if len(logical) > 0 {
		loc += "  " + strings.Join(logical, " › ")
	}
	fmt.Fprintf(w, "    %s\n", p.cyan(loc))
	for _, line := range wrapWords(f.Message, width-6) {
		fmt.Fprintf(w, "    %s\n", line)
	}
	if ev := strings.TrimSpace(f.Evidence); ev != "" {
		for _, line := range strings.Split(ev, "\n") {
			fmt.Fprintf(w, "    %s %s\n", p.dim("│"), line)
		}
	}
	for j, line := range wrapWords(f.Fix, width-6) {
		prefix := "    " + p.green("→") + " "
		if j > 0 {
			prefix = "      "
		}
		fmt.Fprintln(w, prefix+line)
	}
}

// ----- helpers ---------------------------------------------------------------

type palette struct {
	enabled bool
}

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[1m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiYellow  = "\x1b[33m"
	ansiCyan    = "\x1b[36m"
	ansiGreen   = "\x1b[32m"
	ansiBgRed   = "\x1b[41m"
	ansiWhiteFg = "\x1b[97m"
)

func (p palette) wrap(code, s string) string {
	if !p.enabled {
		return s
	}
	return code + s + ansiReset
}

func (p palette) bold(s string) string   { return p.wrap(ansiBold, s) }
func (p palette) dim(s string) string    { return p.wrap(ansiDim, s) }
func (p palette) red(s string) string    { return p.wrap(ansiRed+ansiBold, s) }
func (p palette) yellow(s string) string { return p.wrap(ansiYellow+ansiBold, s) }
func (p palette) cyan(s string) string   { return p.wrap(ansiCyan, s) }
func (p palette) green(s string) string  { return p.wrap(ansiGreen+ansiBold, s) }

// severity returns a padded, colored tag for the severity. Critical gets
// reverse-video for emphasis; lower severities get foreground color only.
func (p palette) severity(sev findings.Severity, padded string) string {
	switch sev {
	case findings.Critical:
		return p.wrap(ansiBgRed+ansiWhiteFg+ansiBold, padded)
	case findings.High:
		return p.red(padded)
	case findings.Medium:
		return p.yellow(padded)
	case findings.Low:
		return p.cyan(padded)
	}
	return padded
}

func countBySeverity(fs []findings.Finding) map[findings.Severity]int {
	out := map[findings.Severity]int{}
	for _, f := range fs {
		out[f.Severity]++
	}
	return out
}

func formatCountSummary(counts map[findings.Severity]int, p palette) string {
	parts := make([]string, 0, 4)
	for _, sev := range findings.Severities {
		n := counts[sev]
		if n == 0 {
			continue
		}
		label := fmt.Sprintf("%d %s", n, sev)
		switch sev {
		case findings.Critical, findings.High:
			label = p.red(label)
		case findings.Medium:
			label = p.yellow(label)
		case findings.Low:
			label = p.cyan(label)
		}
		parts = append(parts, label)
	}
	if len(parts) == 0 {
		return ""
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// wrapWords word-wraps s to at most maxWidth columns. Splits on whitespace;
// words longer than maxWidth get their own line untruncated.
func wrapWords(s string, maxWidth int) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if maxWidth < 20 {
		maxWidth = 20
	}
	words := strings.Fields(s)
	var lines []string
	var cur strings.Builder
	for _, w := range words {
		add := len(w)
		if cur.Len() > 0 {
			add += 1 // space
		}
		if cur.Len() > 0 && cur.Len()+add > maxWidth {
			lines = append(lines, cur.String())
			cur.Reset()
		}
		if cur.Len() > 0 {
			cur.WriteByte(' ')
		}
		cur.WriteString(w)
	}
	if cur.Len() > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}
