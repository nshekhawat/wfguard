package posture

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/go-github/v93/github"
)

// fakeAPI serves canned JSON per path; a nil body means 404, an int body
// is returned as that HTTP status.
func fakeAPI(t *testing.T, routes map[string]any) *Checker {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := routes[r.URL.Path]
		switch v := body.(type) {
		case nil:
			http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		case int:
			http.Error(w, `{"message":"denied"}`, v)
		default:
			_ = json.NewEncoder(w).Encode(v)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := github.NewClient(github.WithEnterpriseURLs(srv.URL+"/api/v3/", srv.URL+"/api/v3/"))
	if err != nil {
		t.Fatal(err)
	}
	return &Checker{Client: c}
}

func byID(cs []Check) map[string]Check {
	m := map[string]Check{}
	for _, c := range cs {
		m[c.ID] = c
	}
	return m
}

func TestOrgChecks(t *testing.T) {
	c := fakeAPI(t, map[string]any{
		"/api/v3/orgs/o/actions/permissions":          map[string]any{"allowed_actions": "all", "sha_pinning_required": true},
		"/api/v3/orgs/o/actions/permissions/workflow": map[string]any{"default_workflow_permissions": "write", "can_approve_pull_request_reviews": false},
	})
	got := byID(c.Org(context.Background(), "o"))
	want := map[string]Status{
		"org-allowed-actions":        Fail,
		"org-sha-pinning":            Pass,
		"default-token-read-only":    Fail,
		"actions-cannot-approve-prs": Pass,
	}
	for id, st := range want {
		if got[id].Status != st {
			t.Errorf("%s = %s, want %s (%s)", id, got[id].Status, st, got[id].Detail)
		}
	}
	if got["org-allowed-actions"].Fix == "" || got["default-token-read-only"].Fix == "" {
		t.Error("failing checks must carry a fix")
	}
}

func TestOrgChecksMissingFieldsAreUnknown(t *testing.T) {
	c := fakeAPI(t, map[string]any{
		"/api/v3/orgs/o/actions/permissions":          map[string]any{"allowed_actions": "selected"}, // no sha_pinning_required
		"/api/v3/orgs/o/actions/permissions/workflow": http.StatusForbidden,
	})
	got := byID(c.Org(context.Background(), "o"))
	for id, st := range map[string]Status{
		"org-allowed-actions":        Pass,
		"org-sha-pinning":            Unknown,
		"default-token-read-only":    Unknown,
		"actions-cannot-approve-prs": Unknown,
	} {
		if got[id].Status != st {
			t.Errorf("%s = %s, want %s", id, got[id].Status, st)
		}
	}
}

func TestRepoChecks(t *testing.T) {
	base := map[string]any{
		"/api/v3/repos/o/r/actions/permissions/workflow": map[string]any{"default_workflow_permissions": "read", "can_approve_pull_request_reviews": true},
	}
	cases := []struct {
		name   string
		extra  map[string]any
		lock   bool
		owners bool
		want   map[string]Status
	}{
		{
			name: "ruleset requires PRs, approval for all outsiders",
			extra: map[string]any{
				"/api/v3/repos/o/r/actions/permissions/fork-pr-contributor-approval": map[string]any{"approval_policy": "all_external_contributors"},
				"/api/v3/repos/o/r/rules/branches/main":                              []map[string]any{{"type": "pull_request"}},
			},
			lock: true, owners: true,
			want: map[string]Status{
				"default-token-read-only": Pass, "actions-cannot-approve-prs": Fail, "fork-pr-approval": Pass,
				"default-branch-protected": Pass, "workflow-codeowners": Pass, "workflow-lockfile": Pass,
			},
		},
		{
			name: "classic branch protection, first-time contributors only",
			extra: map[string]any{
				"/api/v3/repos/o/r/actions/permissions/fork-pr-contributor-approval": map[string]any{"approval_policy": "first_time_contributors"},
				"/api/v3/repos/o/r/rules/branches/main":                              []map[string]any{},
				"/api/v3/repos/o/r/branches/main/protection":                         map[string]any{"required_pull_request_reviews": map[string]any{}},
			},
			want: map[string]Status{
				"fork-pr-approval": Fail, "default-branch-protected": Pass, "workflow-codeowners": Fail, "workflow-lockfile": Fail,
			},
		},
		{
			name: "unprotected branch (404) fails",
			extra: map[string]any{
				"/api/v3/repos/o/r/rules/branches/main":      []map[string]any{},
				"/api/v3/repos/o/r/branches/main/protection": nil,
			},
			want: map[string]Status{"default-branch-protected": Fail, "fork-pr-approval": Unknown},
		},
		{
			name: "unreadable protection (403) is unknown, not a failure",
			extra: map[string]any{
				"/api/v3/repos/o/r/rules/branches/main":      []map[string]any{},
				"/api/v3/repos/o/r/branches/main/protection": http.StatusForbidden,
			},
			want: map[string]Status{"default-branch-protected": Unknown},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			routes := map[string]any{}
			for k, v := range base {
				routes[k] = v
			}
			for k, v := range tc.extra {
				routes[k] = v
			}
			got := byID(fakeAPI(t, routes).Repo(context.Background(), "o", "r", "main", tc.lock, tc.owners))
			for id, st := range tc.want {
				if got[id].Status != st {
					t.Errorf("%s = %s, want %s (%s)", id, got[id].Status, st, got[id].Detail)
				}
			}
		})
	}
}

func TestSummaryAndFailed(t *testing.T) {
	cs := []Check{{ID: "a", Status: Fail, Severity: "low"}, {ID: "b", Status: Fail, Severity: "high"}, {ID: "c", Status: Pass}}
	if s := Summary(cs); s[Fail] != 2 || s[Pass] != 1 {
		t.Errorf("summary = %v", s)
	}
	if f := Failed(cs); len(f) != 2 || f[0].ID != "b" {
		t.Errorf("failed = %+v", f)
	}
}
