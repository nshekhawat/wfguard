// Package online implements wfguard's GitHub API access: the lookups behind
// online rules (advisories, impostor commits, repository metadata) and
// fetching repositories/organizations for remote scans.
//
// All lookups are memoized for the lifetime of a Client, so scanning an
// organization where hundreds of workflows use actions/checkout costs one
// API call per distinct action, not per reference.
package online

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/google/go-github/v93/github"

	"github.com/nshekhawat/wfguard/v2/internal/advisory"
	"github.com/nshekhawat/wfguard/v2/internal/rules"
)

// Client wraps a go-github client with memoization.
type Client struct {
	GH *github.Client

	mu    sync.Mutex
	memo  map[string]any
	locks map[string]*sync.Mutex
}

// New returns a Client. token may be empty (anonymous, 60 req/h).
func New(token, baseURL string) (*Client, error) {
	opts := []github.ClientOptionsFunc{github.WithUserAgent("wfguard")}
	if token != "" {
		opts = append(opts, github.WithAuthToken(token))
	}
	if baseURL != "" { // GitHub Enterprise Server: https://ghe.example.com/api/v3/
		opts = append(opts, github.WithEnterpriseURLs(baseURL, baseURL))
	}
	gh, err := github.NewClient(opts...)
	if err != nil {
		return nil, err
	}
	return &Client{GH: gh, memo: map[string]any{}, locks: map[string]*sync.Mutex{}}, nil
}

// memoize runs fn once per key, even under concurrent callers.
func memoize[T any](c *Client, key string, fn func() (T, error)) (T, error) {
	c.mu.Lock()
	l := c.locks[key]
	if l == nil {
		l = &sync.Mutex{}
		c.locks[key] = l
	}
	c.mu.Unlock()
	l.Lock()
	defer l.Unlock()

	c.mu.Lock()
	if v, ok := c.memo[key]; ok {
		c.mu.Unlock()
		if e, isErr := v.(error); isErr {
			var zero T
			return zero, e
		}
		return v.(T), nil
	}
	c.mu.Unlock()
	v, err := fn()
	c.mu.Lock()
	if err != nil {
		c.memo[key] = err
	} else {
		c.memo[key] = v
	}
	c.mu.Unlock()
	return v, err
}

// getJSON performs a GET against the REST API.
func (c *Client) getJSON(ctx context.Context, path string, v any) (*github.Response, error) {
	req, err := c.GH.NewRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	return c.GH.Do(req, v)
}

func isNotFound(resp *github.Response, err error) bool {
	if resp != nil && resp.StatusCode == http.StatusNotFound {
		return true
	}
	var er *github.ErrorResponse
	return errors.As(err, &er) && er.Response != nil && er.Response.StatusCode == http.StatusNotFound
}

var _ rules.Online = (*Client)(nil)

// Advisories returns reviewed and malware GHSA advisories affecting repo in
// the `actions` ecosystem. Call PrefetchAdvisories first when looking up
// many repositories: it fetches them in batches.
func (c *Client) Advisories(ctx context.Context, repo string) ([]advisory.Advisory, error) {
	repo = strings.ToLower(repo)
	return memoize(c, "adv:"+repo, func() ([]advisory.Advisory, error) {
		m, err := c.fetchAdvisories(ctx, []string{repo})
		return m[repo], err
	})
}

// PrefetchAdvisories looks up many action repositories with batched
// requests (the API accepts a list of packages in `affects`) and seeds the
// memo so later Advisories calls are free.
func (c *Client) PrefetchAdvisories(ctx context.Context, repos []string) error {
	var todo []string
	c.mu.Lock()
	seen := map[string]bool{}
	for _, r := range repos {
		r = strings.ToLower(r)
		if _, ok := c.memo["adv:"+r]; !ok && !seen[r] {
			seen[r] = true
			todo = append(todo, r)
		}
	}
	c.mu.Unlock()
	for len(todo) > 0 {
		n := min(len(todo), 50)
		batch := todo[:n]
		todo = todo[n:]
		res, err := c.fetchAdvisories(ctx, batch)
		if err != nil {
			return err
		}
		c.mu.Lock()
		for _, r := range batch {
			c.memo["adv:"+r] = res[r]
		}
		c.mu.Unlock()
	}
	return nil
}

func (c *Client) fetchAdvisories(ctx context.Context, repos []string) (map[string][]advisory.Advisory, error) {
	out := map[string][]advisory.Advisory{}
	want := map[string]bool{}
	for _, r := range repos {
		want[r] = true
		out[r] = nil
	}
	for _, typ := range []string{"reviewed", "malware"} {
		q := url.Values{"ecosystem": {"actions"}, "affects": {strings.Join(repos, ",")}, "type": {typ}, "per_page": {"100"}}
		q.Del("after")
		for page := 1; page <= 10; page++ {
			var raw []struct {
				GHSA      string  `json:"ghsa_id"`
				CVE       string  `json:"cve_id"`
				Summary   string  `json:"summary"`
				Severity  string  `json:"severity"`
				URL       string  `json:"html_url"`
				Withdrawn *string `json:"withdrawn_at"`
				Vulns     []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
					Range   string          `json:"vulnerable_version_range"`
					Patched json.RawMessage `json:"first_patched_version"`
				} `json:"vulnerabilities"`
			}
			resp, err := c.getJSON(ctx, "advisories?"+q.Encode(), &raw)
			if err != nil {
				return nil, err
			}
			for _, a := range raw {
				if a.Withdrawn != nil {
					continue
				}
				per := map[string]*advisory.Advisory{}
				for _, v := range a.Vulns {
					n := strings.ToLower(v.Package.Name)
					repo := n
					if parts := strings.SplitN(n, "/", 3); len(parts) >= 2 {
						repo = parts[0] + "/" + parts[1]
					}
					if !want[repo] {
						continue
					}
					adv := per[repo]
					if adv == nil {
						adv = &advisory.Advisory{ID: a.GHSA, CVE: a.CVE, Summary: a.Summary, Severity: a.Severity, URL: a.URL}
						if typ == "malware" {
							adv.Severity = "critical"
						}
						per[repo] = adv
					}
					adv.Ranges = append(adv.Ranges, v.Range)
					adv.Patched = append(adv.Patched, patchedVersion(v.Patched))
				}
				for repo, adv := range per {
					out[repo] = append(out[repo], *adv)
				}
			}
			// This endpoint is cursor-paginated (Link: ...after=...).
			if resp == nil || resp.After == "" {
				break
			}
			q.Set("after", resp.After)
		}
	}
	return out, nil
}

// first_patched_version is a string in the global advisories API but an
// object ({"identifier": "..."}) in some other endpoints.
func patchedVersion(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		Identifier string `json:"identifier"`
	}
	_ = json.Unmarshal(raw, &o)
	return o.Identifier
}

type repoMeta struct {
	FullName      string `json:"full_name"`
	Archived      bool   `json:"archived"`
	DefaultBranch string `json:"default_branch"`
	Fork          bool   `json:"fork"`
	Private       bool   `json:"private"`
	Visibility    string `json:"visibility"`
	exists        bool
}

func (c *Client) repoMeta(ctx context.Context, repo string) (repoMeta, error) {
	return memoize(c, "repo:"+repo, func() (repoMeta, error) {
		var m repoMeta
		resp, err := c.getJSON(ctx, "repos/"+repo, &m)
		if isNotFound(resp, err) {
			return repoMeta{}, nil
		}
		if err != nil {
			return repoMeta{}, err
		}
		m.exists = true
		return m, nil
	})
}

// RepoInfo returns archived/existence/canonical-name metadata.
func (c *Client) RepoInfo(ctx context.Context, repo string) (rules.RepoInfo, error) {
	m, err := c.repoMeta(ctx, repo)
	if err != nil {
		return rules.RepoInfo{}, err
	}
	info := rules.RepoInfo{Archived: m.Archived, Exists: m.exists, FullName: m.FullName, OwnerExists: true}
	if !m.exists {
		owner, _, _ := strings.Cut(repo, "/")
		info.OwnerExists, err = memoize(c, "owner:"+strings.ToLower(owner), func() (bool, error) {
			resp, err := c.getJSON(ctx, "users/"+url.PathEscape(owner), nil)
			if isNotFound(resp, err) {
				return false, nil
			}
			return true, err
		})
		if err != nil {
			return rules.RepoInfo{}, err
		}
	}
	return info, nil
}

type tag struct {
	Name   string `json:"name"`
	Commit struct {
		SHA string `json:"sha"`
	} `json:"commit"`
}

// tags lists up to 500 tags of repo (newest first, as returned by the API).
func (c *Client) tags(ctx context.Context, repo string) ([]tag, error) {
	return memoize(c, "tags:"+repo, func() ([]tag, error) {
		var all []tag
		for page := 1; page <= 5; page++ {
			var ts []tag
			resp, err := c.getJSON(ctx, fmt.Sprintf("repos/%s/tags?per_page=100&page=%d", repo, page), &ts)
			if err != nil {
				return nil, err
			}
			all = append(all, ts...)
			if resp == nil || resp.NextPage == 0 {
				break
			}
		}
		return all, nil
	})
}

// TagsForCommit returns tag names pointing at sha.
func (c *Client) TagsForCommit(ctx context.Context, repo, sha string) ([]string, error) {
	ts, err := c.tags(ctx, repo)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, t := range ts {
		if strings.EqualFold(t.Commit.SHA, sha) {
			out = append(out, t.Name)
		}
	}
	return out, nil
}

// maxReachCompares bounds the compare calls spent on one commit.
const maxReachCompares = 40

// CommitReachable reports whether sha belongs to repo's own history: it is
// tagged, or an ancestor of a branch or of one of the 10 newest tags.
// Commits that only exist in the fork network fail all of these.
//
// The answer is conservative: when the repository has more branches than
// can be checked, an unmatched commit is reported as reachable, because a
// false "impostor" verdict is worse than a missed one.
func (c *Client) CommitReachable(ctx context.Context, repo, sha string) (bool, error) {
	return memoize(c, "reach:"+repo+"@"+sha, func() (bool, error) {
		if tags, err := c.TagsForCommit(ctx, repo, sha); err == nil && len(tags) > 0 {
			return true, nil
		}
		m, err := c.repoMeta(ctx, repo)
		if err != nil {
			return false, err
		}
		if !m.exists {
			return false, fmt.Errorf("repository %s not found or not visible", repo)
		}
		branches, complete, err := c.branches(ctx, repo)
		if err != nil {
			return false, err
		}
		bases := []string{m.DefaultBranch}
		for _, b := range branches {
			if b != m.DefaultBranch {
				bases = append(bases, b)
			}
		}
		if ts, err := c.tags(ctx, repo); err == nil {
			for i := 0; i < len(ts) && i < 10; i++ {
				bases = append(bases, ts[i].Name)
			}
		}
		if len(bases) > maxReachCompares {
			bases, complete = bases[:maxReachCompares], false
		}
		for _, base := range bases {
			var cmp struct {
				Status string `json:"status"`
			}
			resp, err := c.getJSON(ctx, fmt.Sprintf("repos/%s/compare/%s...%s", repo, url.PathEscape(base), sha), &cmp)
			if isNotFound(resp, err) {
				return false, nil // commit unknown to this repo's network
			}
			if err != nil {
				return false, err
			}
			if cmp.Status == "behind" || cmp.Status == "identical" {
				return true, nil
			}
		}
		return !complete, nil
	})
}

// branches lists up to 100 branch names, release-style names first, and
// reports whether that is the complete list.
func (c *Client) branches(ctx context.Context, repo string) ([]string, bool, error) {
	type res struct {
		names    []string
		complete bool
	}
	r, err := memoize(c, "branches:"+repo, func() (res, error) {
		var bs []struct {
			Name string `json:"name"`
		}
		resp, err := c.getJSON(ctx, fmt.Sprintf("repos/%s/branches?per_page=100", repo), &bs)
		if err != nil {
			return res{}, err
		}
		out := res{complete: resp == nil || resp.NextPage == 0}
		var rest []string
		for _, b := range bs {
			if releaseBranchRe.MatchString(b.Name) {
				out.names = append(out.names, b.Name)
			} else {
				rest = append(rest, b.Name)
			}
		}
		out.names = append(out.names, rest...)
		return out, nil
	})
	return r.names, r.complete, err
}

var releaseBranchRe = regexp.MustCompile(`(?i)^(main|master|release|releases/|stable|v?\d)`)

// ResolveRef resolves repo@ref to a commit SHA and the most specific version
// tag pointing at it (e.g. "v4" -> sha of v4.2.2, "v4.2.2").
func (c *Client) ResolveRef(ctx context.Context, repo, ref string) (string, string, error) {
	type res struct{ sha, version string }
	r, err := memoize(c, "ref:"+repo+"@"+ref, func() (res, error) {
		var commit struct {
			SHA string `json:"sha"`
		}
		if _, err := c.getJSON(ctx, fmt.Sprintf("repos/%s/commits/%s", repo, url.PathEscape(ref)), &commit); err != nil {
			return res{}, err
		}
		version := ref
		if tags, err := c.TagsForCommit(ctx, repo, commit.SHA); err == nil {
			for _, t := range tags {
				if strings.Count(t, ".") > strings.Count(version, ".") && strings.HasPrefix(strings.TrimPrefix(t, "v"), strings.TrimPrefix(ref, "v")) {
					version = t
				}
			}
		}
		return res{commit.SHA, version}, nil
	})
	return r.sha, r.version, err
}
