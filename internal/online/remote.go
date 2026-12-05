package online

import (
	"context"
	"encoding/base64"
	"fmt"
	"io/fs"
	"net/url"
	"path"
	"strings"
	"testing/fstest"

	"github.com/nshekhawat/wfguard/v2/internal/ingest"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// RemoteRepo is a repository fetched over the API.
type RemoteRepo struct {
	FullName      string
	DefaultBranch string
	Ref           string
	FS            fs.FS
	// Truncated is set when the repository tree was too large for one API
	// response. Workflows are still complete (fetched separately); nested
	// action.yml files may be missing.
	Truncated bool
}

// RepoSummary is a repository listed in an organization.
type RepoSummary struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Archived      bool   `json:"archived"`
	Fork          bool   `json:"fork"`
	Private       bool   `json:"private"`
	Visibility    string `json:"visibility"`
}

// ListRepos lists repositories of an organization (or user).
func (c *Client) ListRepos(ctx context.Context, owner string) ([]RepoSummary, error) {
	var all []RepoSummary
	base := "orgs/" + owner + "/repos?type=all&per_page=100"
	for page := 1; ; page++ {
		var rs []RepoSummary
		resp, err := c.getJSON(ctx, fmt.Sprintf("%s&page=%d", base, page), &rs)
		if page == 1 && isNotFound(resp, err) && strings.HasPrefix(base, "orgs/") {
			base = "users/" + owner + "/repos?type=owner&per_page=100"
			page = 0
			continue
		}
		if err != nil {
			return nil, err
		}
		all = append(all, rs...)
		if resp == nil || resp.NextPage == 0 {
			return all, nil
		}
	}
}

// FetchRepo downloads the Actions-relevant files of owner/repo at ref (the
// default branch when ref is "") into an in-memory filesystem.
func (c *Client) FetchRepo(ctx context.Context, fullName, ref string) (*RemoteRepo, error) {
	m, err := c.repoMeta(ctx, fullName)
	if err != nil {
		return nil, err
	}
	if !m.exists {
		return nil, fmt.Errorf("repository %s not found (or token lacks access)", fullName)
	}
	if ref == "" {
		ref = m.DefaultBranch
	}
	var tree struct {
		Truncated bool `json:"truncated"`
		Tree      []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			SHA  string `json:"sha"`
			Size int    `json:"size"`
		} `json:"tree"`
	}
	resp, err := c.getJSON(ctx, fmt.Sprintf("repos/%s/git/trees/%s?recursive=1", fullName, url.PathEscape(ref)), &tree)
	if isNotFound(resp, err) {
		return &RemoteRepo{FullName: m.FullName, DefaultBranch: m.DefaultBranch, Ref: ref, FS: fstest.MapFS{}}, nil // empty repo
	}
	if err != nil {
		return nil, err
	}
	if tree.Truncated {
		// The recursive listing was cut off. Workflows are what matter most,
		// so list their directory directly and merge it in.
		var sub struct {
			Tree []struct {
				Path string `json:"path"`
				Type string `json:"type"`
				SHA  string `json:"sha"`
				Size int    `json:"size"`
			} `json:"tree"`
		}
		resp, err := c.getJSON(ctx, fmt.Sprintf("repos/%s/git/trees/%s", fullName, url.PathEscape(ref+":.github/workflows")), &sub)
		if err != nil && !isNotFound(resp, err) {
			return nil, err
		}
		have := map[string]bool{}
		for _, e := range tree.Tree {
			have[e.Path] = true
		}
		for _, e := range sub.Tree {
			e.Path = ".github/workflows/" + e.Path
			if !have[e.Path] {
				tree.Tree = append(tree.Tree, e)
			}
		}
	}
	notable := map[string]bool{}
	for _, n := range ingest.NotableFiles {
		notable[n] = true
	}
	mfs := fstest.MapFS{}
	for _, e := range tree.Tree {
		if e.Type != "blob" {
			continue
		}
		dir, base := path.Split(e.Path)
		wanted := (dir == ".github/workflows/" && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml"))) ||
			((base == "action.yml" || base == "action.yaml") && !skipped(e.Path)) ||
			e.Path == workflow.LockfilePath // content needed, not just presence
		if notable[e.Path] {
			mfs[e.Path] = &fstest.MapFile{} // presence is enough
			if !wanted {
				continue
			}
		}
		if !wanted || e.Size > 1<<20 {
			continue
		}
		var blob struct {
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
		}
		if _, err := c.getJSON(ctx, fmt.Sprintf("repos/%s/git/blobs/%s", fullName, e.SHA), &blob); err != nil {
			return nil, fmt.Errorf("%s: fetch %s: %w", fullName, e.Path, err)
		}
		data := []byte(blob.Content)
		if blob.Encoding == "base64" {
			data, err = base64.StdEncoding.DecodeString(strings.ReplaceAll(blob.Content, "\n", ""))
			if err != nil {
				return nil, fmt.Errorf("%s: decode %s: %w", fullName, e.Path, err)
			}
		}
		mfs[e.Path] = &fstest.MapFile{Data: data}
	}
	return &RemoteRepo{FullName: m.FullName, DefaultBranch: m.DefaultBranch, Ref: ref, FS: mfs, Truncated: tree.Truncated}, nil
}

func skipped(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		switch seg {
		case "node_modules", "vendor", ".git", "dist", "build", "target", ".venv", "venv":
			return true
		}
	}
	return false
}
