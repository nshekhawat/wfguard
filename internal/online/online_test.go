package online

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nshekhawat/wfguard/v2/internal/ingest"
)

const goodSHA = "1111111111111111111111111111111111111111"
const forkSHA = "2222222222222222222222222222222222222222"
const branchSHA = "3333333333333333333333333333333333333333"

func server(t *testing.T) (*Client, *int) {
	t.Helper()
	calls := 0
	mux := http.NewServeMux()
	js := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	mux.HandleFunc("/api/v3/advisories", func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Query().Get("type") == "malware" {
			js(w, []any{})
			return
		}
		js(w, []map[string]any{{
			"ghsa_id": "GHSA-1", "summary": "bad", "severity": "high",
			"vulnerabilities": []map[string]any{
				{"package": map[string]string{"ecosystem": "actions", "name": "o/r"}, "vulnerable_version_range": "< 2.0.0", "first_patched_version": "2.0.0"},
				{"package": map[string]string{"ecosystem": "actions", "name": "other/x"}, "vulnerable_version_range": "< 9"},
			},
		}})
	})
	mux.HandleFunc("/api/v3/repos/o/r", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"full_name": "o/r", "default_branch": "main"})
	})
	mux.HandleFunc("/api/v3/repos/o/r/tags", func(w http.ResponseWriter, r *http.Request) {
		js(w, []map[string]any{{"name": "v1.2.3", "commit": map[string]string{"sha": goodSHA}}, {"name": "v1", "commit": map[string]string{"sha": goodSHA}}})
	})
	mux.HandleFunc("/api/v3/repos/o/r/branches", func(w http.ResponseWriter, r *http.Request) {
		js(w, []map[string]string{{"name": "main"}, {"name": "feature"}, {"name": "releases/v2"}})
	})
	mux.HandleFunc("/api/v3/repos/o/r/compare/", func(w http.ResponseWriter, r *http.Request) {
		// branchSHA is an ancestor of releases/v2 only.
		if strings.HasSuffix(r.URL.Path, "releases/v2..."+branchSHA) || strings.HasSuffix(r.URL.Path, "releases%2Fv2..."+branchSHA) {
			js(w, map[string]string{"status": "behind"})
			return
		}
		js(w, map[string]string{"status": "diverged"})
	})
	mux.HandleFunc("/api/v3/users/gone", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	})
	mux.HandleFunc("/api/v3/users/o", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]string{"login": "o"})
	})
	mux.HandleFunc("/api/v3/repos/o/private", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	})
	mux.HandleFunc("/api/v3/repos/o/r/commits/v1", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]string{"sha": goodSHA})
	})
	mux.HandleFunc("/api/v3/repos/o/r/git/trees/main", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]any{"tree": []map[string]any{
			{"path": ".github/workflows/ci.yml", "type": "blob", "sha": "b1", "size": 10},
			{"path": "src/main.go", "type": "blob", "sha": "b2", "size": 10},
			{"path": ".github/CODEOWNERS", "type": "blob", "sha": "b3", "size": 10},
		}})
	})
	mux.HandleFunc("/api/v3/repos/o/r/git/blobs/b1", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]string{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte("on: push\njobs: {}\n"))})
	})
	mux.HandleFunc("/api/v3/repos/gone/away", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	})
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	mux.HandleFunc("/api/v3/repos/o/r/contents/sub/action.yml", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ref") != goodSHA {
			http.Error(w, "wrong ref", http.StatusBadRequest)
			return
		}
		js(w, map[string]string{"type": "file", "encoding": "base64", "content": b64("runs:\n  using: node24\n  main: dist/index.js\n")})
	})
	mux.HandleFunc("/api/v3/repos/o/r/contents/sub/dist/index.js", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]string{"type": "file", "encoding": "base64", "content": b64("console.log(1)")})
	})
	mux.HandleFunc("/api/v3/repos/o/r/contents/", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
	})
	mux.HandleFunc("/api/v3/repos/o/r/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		js(w, map[string]string{"tag_name": "v1.2.3"})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	c, err := New("", srv.URL+"/api/v3/")
	if err != nil {
		t.Fatal(err)
	}
	return c, &calls
}

func TestAdvisoriesFilterAndMemoize(t *testing.T) {
	c, calls := server(t)
	for i := 0; i < 3; i++ {
		advs, err := c.Advisories(context.Background(), "o/r")
		if err != nil || len(advs) != 1 || len(advs[0].Ranges) != 1 || advs[0].Patched[0] != "2.0.0" {
			t.Fatalf("advisories: %+v %v", advs, err)
		}
	}
	if *calls != 2 { // reviewed + malware, once
		t.Errorf("advisory API calls = %d, want 2 (memoized)", *calls)
	}
	if err := c.PrefetchAdvisories(context.Background(), []string{"O/R", "a/b", "c/d"}); err != nil {
		t.Fatal(err)
	}
	if *calls != 4 { // one batched pair for a/b + c/d; o/r already cached
		t.Errorf("after prefetch calls = %d, want 4", *calls)
	}
	if advs, _ := c.Advisories(context.Background(), "a/b"); len(advs) != 0 || *calls != 4 {
		t.Errorf("prefetched lookup hit the API or returned wrong data")
	}
}

func TestReachabilityAndRefs(t *testing.T) {
	c, _ := server(t)
	ctx := context.Background()
	if ok, err := c.CommitReachable(ctx, "o/r", goodSHA); err != nil || !ok {
		t.Errorf("tagged commit should be reachable: %v %v", ok, err)
	}
	if ok, err := c.CommitReachable(ctx, "o/r", forkSHA); err != nil || ok {
		t.Errorf("diverged commit should be an impostor: %v %v", ok, err)
	}
	sha, ver, err := c.ResolveRef(ctx, "o/r", "v1")
	if err != nil || sha != goodSHA || ver != "v1.2.3" {
		t.Errorf("ResolveRef = %s %s %v", sha, ver, err)
	}
	if ok, err := c.CommitReachable(ctx, "o/r", branchSHA); err != nil || !ok {
		t.Errorf("commit on a non-default branch should be reachable: %v %v", ok, err)
	}
	info, err := c.RepoInfo(ctx, "gone/away")
	if err != nil || info.Exists || info.OwnerExists {
		t.Errorf("missing owner: %+v %v", info, err)
	}
	info, err = c.RepoInfo(ctx, "o/private")
	if err != nil || info.Exists || !info.OwnerExists {
		t.Errorf("invisible repo of an existing owner: %+v %v", info, err)
	}
}

func TestFetchRepo(t *testing.T) {
	c, _ := server(t)
	rr, err := c.FetchRepo(context.Background(), "o/r", "")
	if err != nil {
		t.Fatal(err)
	}
	repo, errs := ingest.Load(rr.FS, rr.FullName)
	if len(errs) != 0 || len(repo.Workflows) != 1 || !repo.Files[".github/CODEOWNERS"] {
		t.Fatalf("remote repo: %+v %v", repo, errs)
	}
	if !strings.HasPrefix(repo.Workflows[0].Line(1), "on: push") {
		t.Errorf("content not decoded")
	}
}

func TestActionSource(t *testing.T) {
	c, _ := server(t)
	a, err := c.ActionSource(context.Background(), "o/r/sub@v1")
	if err != nil {
		t.Fatal(err)
	}
	if a.SHA != goodSHA || a.PinnedToSHA || a.Path != "sub" || a.Using != "node24" ||
		a.EntryScript != "console.log(1)" || a.LatestRelease != "v1.2.3" || a.WellKnownOrg {
		t.Errorf("unexpected source: %+v", a)
	}
	if _, err := c.ActionSource(context.Background(), "./local"); err == nil {
		t.Error("local action should be rejected")
	}
}
