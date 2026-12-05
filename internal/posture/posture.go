// Package posture checks GitHub organization and repository settings that
// determine how exposed Actions workflows are: default token permissions,
// allowed-actions and SHA-pinning policies, fork-PR approval, branch/ruleset
// protection of workflow files, and lockfile adoption.
//
// Settings are read through the GitHub REST API with raw requests so the
// checks keep working as GitHub adds fields; a check whose endpoint is not
// readable with the supplied token reports "unknown" rather than failing.
package posture

import (
	"context"
	"fmt"
	"net/http"

	"github.com/google/go-github/v93/github"

	"github.com/nshekhawat/wfguard/v2/internal/findings"
)

// Status of a posture check.
type Status string

const (
	Pass    Status = "pass"
	Fail    Status = "fail"
	Unknown Status = "unknown"
)

// Check is one posture control evaluation.
type Check struct {
	ID       string            `json:"id"`
	Scope    string            `json:"scope"` // org name or owner/repo
	Title    string            `json:"title"`
	Status   Status            `json:"status"`
	Severity findings.Severity `json:"severity"`
	Detail   string            `json:"detail"`
	Fix      string            `json:"fix,omitempty"`
}

// Checker evaluates settings via the GitHub API.
type Checker struct {
	Client *github.Client
}

func (c *Checker) getJSON(ctx context.Context, path string, v any) (int, error) {
	req, err := c.Client.NewRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.Client.Do(req, v)
	code := 0
	if resp != nil {
		code = resp.StatusCode
	}
	return code, err
}

func unknown(id, scope, title string, sev findings.Severity, err error) Check {
	return Check{ID: id, Scope: scope, Title: title, Status: Unknown, Severity: sev, Detail: fmt.Sprintf("could not read setting: %v", err)}
}

// Org evaluates organization-level Actions settings.
func (c *Checker) Org(ctx context.Context, org string) []Check {
	var out []Check

	// Allowed actions + SHA pinning policy.
	var perms struct {
		EnabledRepositories string `json:"enabled_repositories"`
		AllowedActions      string `json:"allowed_actions"`
		SHAPinningRequired  *bool  `json:"sha_pinning_required"`
	}
	if _, err := c.getJSON(ctx, "orgs/"+org+"/actions/permissions", &perms); err != nil {
		out = append(out, unknown("org-allowed-actions", org, "Allowed actions policy", findings.Medium, err))
		out = append(out, unknown("org-sha-pinning", org, "SHA pinning required", findings.Medium, err))
	} else {
		ck := Check{ID: "org-allowed-actions", Scope: org, Title: "Allowed actions policy", Severity: findings.Medium}
		if perms.AllowedActions == "all" {
			ck.Status, ck.Detail = Fail, "Any action from any publisher may run."
			ck.Fix = "Restrict to `selected` actions (GitHub-owned, verified creators, and an allow-list), and block known-compromised actions with `!owner/repo` entries."
		} else {
			ck.Status, ck.Detail = Pass, "allowed_actions: "+perms.AllowedActions
		}
		out = append(out, ck)
		pin := Check{ID: "org-sha-pinning", Scope: org, Title: "SHA pinning required", Severity: findings.Medium}
		switch {
		case perms.SHAPinningRequired == nil:
			pin.Status, pin.Detail = Unknown, "Setting not returned by the API (insufficient scope or older GHES)."
		case *perms.SHAPinningRequired:
			pin.Status, pin.Detail = Pass, "Actions must be pinned to a full-length commit SHA."
		default:
			pin.Status, pin.Detail = Fail, "Workflows may reference actions by mutable tags/branches."
			pin.Fix = "Enable \"Require actions to be pinned to a full-length commit SHA\" in the organization's Actions policy."
		}
		out = append(out, pin)
	}

	out = append(out, c.workflowPerms(ctx, "orgs/"+org, org)...)
	return out
}

// Repo evaluates repository-level settings. defaultBranch may be "".
func (c *Checker) Repo(ctx context.Context, owner, repo, defaultBranch string, hasLockfile, hasCodeowners bool) []Check {
	scope := owner + "/" + repo
	var out []Check
	out = append(out, c.workflowPerms(ctx, "repos/"+scope, scope)...)

	// Fork PR approval policy (public repos).
	var fork struct {
		ApprovalPolicy string `json:"approval_policy"`
	}
	if _, err := c.getJSON(ctx, "repos/"+scope+"/actions/permissions/fork-pr-contributor-approval", &fork); err == nil {
		ck := Check{ID: "fork-pr-approval", Scope: scope, Title: "Approval for fork PR workflows", Severity: findings.Medium}
		if fork.ApprovalPolicy == "all_external_contributors" {
			ck.Status, ck.Detail = Pass, "All outside contributors need approval."
		} else {
			ck.Status, ck.Detail = Fail, "approval_policy: "+fork.ApprovalPolicy
			ck.Fix = "Require approval for all external contributors (Settings → Actions → General)."
		}
		out = append(out, ck)
	} else {
		// A 404 means the setting is not exposed here (older GHES, private
		// repository): that is still "unknown", not "absent".
		out = append(out, unknown("fork-pr-approval", scope, "Approval for fork PR workflows", findings.Medium, err))
	}

	// Workflow file protection: rulesets or branch protection on the default branch.
	if defaultBranch != "" {
		var rs []struct {
			Type string `json:"type"`
		}
		ck := Check{ID: "default-branch-protected", Scope: scope, Title: "Default branch requires review", Severity: findings.High}
		if _, err := c.getJSON(ctx, fmt.Sprintf("repos/%s/rules/branches/%s", scope, defaultBranch), &rs); err != nil {
			out = append(out, unknown(ck.ID, scope, ck.Title, ck.Severity, err))
		} else {
			hasPR := false
			for _, r := range rs {
				if r.Type == "pull_request" {
					hasPR = true
				}
			}
			if !hasPR {
				var bp struct {
					RequiredPullRequestReviews *struct{} `json:"required_pull_request_reviews"`
				}
				code, err := c.getJSON(ctx, fmt.Sprintf("repos/%s/branches/%s/protection", scope, defaultBranch), &bp)
				switch {
				case err == nil && bp.RequiredPullRequestReviews != nil:
					hasPR = true
				case err != nil && code != http.StatusNotFound:
					// 404 means "not protected"; anything else (403: the
					// token lacks admin read) means we cannot tell.
					ck = unknown(ck.ID, scope, ck.Title, ck.Severity, err)
				}
			}
			if ck.Status == Unknown {
				// keep the unknown verdict
			} else if hasPR {
				ck.Status, ck.Detail = Pass, "Changes to "+defaultBranch+" require a pull request."
			} else {
				ck.Status, ck.Detail = Fail, "Anyone with write access can push workflow changes directly to "+defaultBranch+" (Megalodon pushed ~5,700 such commits)."
				ck.Fix = "Add a ruleset requiring pull requests and code-owner review on the default branch."
			}
			out = append(out, ck)
		}
	}

	co := Check{ID: "workflow-codeowners", Scope: scope, Title: "CODEOWNERS file present", Severity: findings.Low}
	if hasCodeowners {
		co.Status, co.Detail = Pass, "A CODEOWNERS file exists; ensure it covers .github/workflows/**."
	} else {
		co.Status, co.Detail = Fail, "No CODEOWNERS file; workflow changes don't require a designated reviewer."
		co.Fix = "Add `.github/workflows/ @org/security-team` to CODEOWNERS and require code-owner review."
	}
	out = append(out, co)

	lk := Check{ID: "workflow-lockfile", Scope: scope, Title: "Workflow lockfile committed", Severity: findings.Low}
	if hasLockfile {
		lk.Status, lk.Detail = Pass, ".github/workflows/actions.lock present."
	} else {
		lk.Status, lk.Detail = Fail, "No workflow lockfile."
		lk.Fix = "Run `gh actions-lock` (extension github/gh-actions-lock), commit the lockfile, and verify it in CI with `gh actions-lock --verify`."
	}
	out = append(out, lk)
	return out
}

// workflowPerms checks the default GITHUB_TOKEN permissions and whether
// Actions can approve pull requests.
func (c *Checker) workflowPerms(ctx context.Context, base, scope string) []Check {
	var wp struct {
		DefaultWorkflowPermissions   string `json:"default_workflow_permissions"`
		CanApprovePullRequestReviews bool   `json:"can_approve_pull_request_reviews"`
	}
	if _, err := c.getJSON(ctx, base+"/actions/permissions/workflow", &wp); err != nil {
		return []Check{
			unknown("default-token-read-only", scope, "Default GITHUB_TOKEN is read-only", findings.High, err),
			unknown("actions-cannot-approve-prs", scope, "Actions cannot approve pull requests", findings.Medium, err),
		}
	}
	tok := Check{ID: "default-token-read-only", Scope: scope, Title: "Default GITHUB_TOKEN is read-only", Severity: findings.High}
	if wp.DefaultWorkflowPermissions == "read" {
		tok.Status, tok.Detail = Pass, "Default workflow permissions: read."
	} else {
		tok.Status, tok.Detail = Fail, "Default workflow permissions: "+wp.DefaultWorkflowPermissions+"; workflows without a permissions block get a write token."
		tok.Fix = "Set default workflow permissions to \"Read repository contents\"."
	}
	apr := Check{ID: "actions-cannot-approve-prs", Scope: scope, Title: "Actions cannot approve pull requests", Severity: findings.Medium}
	if !wp.CanApprovePullRequestReviews {
		apr.Status, apr.Detail = Pass, "GITHUB_TOKEN cannot approve PRs."
	} else {
		apr.Status, apr.Detail = Fail, "Workflows can approve pull requests, bypassing required reviews."
		apr.Fix = "Disable \"Allow GitHub Actions to create and approve pull requests\"."
	}
	return []Check{tok, apr}
}

// Summary counts checks by status.
func Summary(cs []Check) map[Status]int {
	out := map[Status]int{}
	for _, c := range cs {
		out[c.Status]++
	}
	return out
}

// Failed returns failing checks, most severe first.
func Failed(cs []Check) []Check {
	var out []Check
	for _, s := range findings.Severities {
		for _, c := range cs {
			if c.Status == Fail && c.Severity == s {
				out = append(out, c)
			}
		}
	}
	return out
}
