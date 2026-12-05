package online

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"path"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/rules"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// ActionSource is the published source of one remote action reference, as
// the optional LLM pass inspects it.
type ActionSource struct {
	Uses          string `json:"uses"`
	Repo          string `json:"repo"`           // owner/repo
	Path          string `json:"path,omitempty"` // sub-directory of the action
	Ref           string `json:"ref"`
	SHA           string `json:"sha"`
	PinnedToSHA   bool   `json:"pinned_to_sha"`
	LatestRelease string `json:"latest_release,omitempty"`
	WellKnownOrg  bool   `json:"well_known_org"`
	Using         string `json:"using,omitempty"` // runs.using
	ActionYAML    string `json:"action_yaml,omitempty"`
	// EntryScript is runs.main for JavaScript actions or the Dockerfile for
	// Docker actions; composite actions keep their steps in ActionYAML.
	EntryScript string `json:"entry_script,omitempty"`
}

// ActionSource resolves uses ("owner/repo[/path]@ref") to a commit and
// fetches its action.yml and entry point at that commit.
func (c *Client) ActionSource(ctx context.Context, uses string) (*ActionSource, error) {
	name, ref, ok := strings.Cut(uses, "@")
	repo := workflow.ActionRepo(uses)
	if !ok || ref == "" || repo == "" || workflow.IsLocalUses(uses) || strings.HasPrefix(uses, "docker://") {
		return nil, fmt.Errorf("not a remote action reference: %q", uses)
	}
	sub := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(name), repo), "/")
	if sub != "" {
		sub = name[len(name)-len(sub):] // keep the original case of the path
	}
	return memoize(c, "src:"+uses, func() (*ActionSource, error) {
		owner, _, _ := strings.Cut(repo, "/")
		a := &ActionSource{Uses: uses, Repo: repo, Path: sub, Ref: ref, WellKnownOrg: rules.IsWellKnownOrg(owner)}
		if workflow.IsSHA(ref) {
			a.SHA, a.PinnedToSHA = ref, true
		} else {
			sha, _, err := c.ResolveRef(ctx, repo, ref)
			if err != nil {
				return nil, fmt.Errorf("resolve %s@%s: %w", repo, ref, err)
			}
			a.SHA = sha
		}
		for _, f := range []string{"action.yml", "action.yaml"} {
			s, err := c.file(ctx, repo, path.Join(sub, f), a.SHA)
			if err != nil {
				return nil, err
			}
			if s != "" {
				a.ActionYAML = s
				if wf, err := workflow.Parse(f, []byte(s), workflow.KindAction); err == nil {
					a.Using = wf.ActionUsing
					entry := ""
					switch {
					case strings.HasPrefix(strings.ToLower(wf.ActionUsing), "node"):
						entry = wf.ActionMain
					case strings.EqualFold(wf.ActionUsing, "docker") && !strings.HasPrefix(wf.ActionImage, "docker://"):
						entry = wf.ActionImage
					}
					if entry != "" {
						a.EntryScript, _ = c.file(ctx, repo, path.Join(sub, entry), a.SHA)
					}
				}
				break
			}
		}
		var rel struct {
			TagName string `json:"tag_name"`
		}
		if _, err := c.getJSON(ctx, "repos/"+repo+"/releases/latest", &rel); err == nil {
			a.LatestRelease = rel.TagName
		}
		return a, nil
	})
}

// file returns the content of p in repo at ref, or "" if it does not exist.
func (c *Client) file(ctx context.Context, repo, p, ref string) (string, error) {
	var fc struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	escaped := (&url.URL{Path: p}).EscapedPath()
	resp, err := c.getJSON(ctx, fmt.Sprintf("repos/%s/contents/%s?ref=%s", repo, escaped, url.QueryEscape(ref)), &fc)
	if isNotFound(resp, err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if fc.Type != "file" || fc.Encoding != "base64" {
		return "", nil // directory, symlink, or too large for the contents API
	}
	b, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(fc.Content, "\n", ""))
	if err != nil {
		return "", err
	}
	return string(b), nil
}
