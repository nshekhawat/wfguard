package report

import (
	_ "embed"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/posture"
)

//go:embed report.html.tmpl
var htmlTmpl string

var htmlFuncs = template.FuncMap{
	"upper":  strings.ToUpper,
	"title":  titleCase,
	"pct":    func(f float64) int { return int(f*100 + 0.5) },
	"docs":   func(id string) string { return DocsURI + "#" + id },
	"count":  func(r *Result, s string) int { return Counts(r.Visible)[findings.Severity(s)] },
	"failed": func(cs []posture.Check) []posture.Check { return posture.Failed(cs) },
	"pstat":  func(cs []posture.Check, s string) int { return posture.Summary(cs)[posture.Status(s)] },
	"first": func(n int, xs any) any {
		switch v := xs.(type) {
		case []string:
			if len(v) > n {
				return v[:n]
			}
		}
		return xs
	},
}

// WriteHTML renders a self-contained HTML report (no external assets), for
// sharing with stakeholders or attaching to audits.
func WriteHTML(w io.Writer, r *Result) error {
	t, err := template.New("report").Funcs(htmlFuncs).Parse(htmlTmpl)
	if err != nil {
		return err
	}
	return t.Execute(w, map[string]any{
		"R":          r,
		"Version":    Version,
		"Generated":  time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		"Severities": findings.Severities,
	})
}
