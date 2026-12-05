package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/nshekhawat/wfguard/v2/internal/advisory"
	"github.com/nshekhawat/wfguard/v2/internal/findings"
	"github.com/nshekhawat/wfguard/v2/internal/workflow"
)

// actionRef is one remote `uses:` (step or reusable-workflow job).
type actionRef struct {
	wf      *workflow.Workflow
	job     *workflow.Job
	step    *workflow.Step // nil for jobs.<id>.uses
	uses    string
	pos     workflow.Pos
	comment string
}

func remoteRefs(r *workflow.Repo) []actionRef {
	var out []actionRef
	for _, wf := range r.All() {
		for _, j := range wf.Jobs {
			if j.IsCall() && !workflow.IsLocalUses(j.Uses) {
				out = append(out, actionRef{wf: wf, job: j, uses: j.Uses, pos: j.UsesPos})
			}
			for _, st := range j.Steps {
				if st.IsUses() && workflow.ActionRepo(st.Uses) != "" {
					out = append(out, actionRef{wf: wf, job: j, step: st, uses: st.Uses, pos: st.UsesPos, comment: st.UsesComment})
				}
			}
		}
	}
	return out
}

// ---- unpinned-action --------------------------------------------------------

// UnpinnedAction flags third-party actions on mutable refs.
type UnpinnedAction struct{}

func (UnpinnedAction) Meta() Meta {
	return Meta{
		ID: "unpinned-action", Title: "Action not pinned to a commit SHA",
		Category: CatSupplyChain, Severity: findings.Medium, Confidence: findings.ConfHigh,
		Summary: "A third-party action or reusable workflow is referenced by a tag or branch.",
		Description: "Tags and branches are mutable: anyone who compromises the action's repository can repoint them and every consumer runs " +
			"the new code on its next run. Tag poisoning was the single most common GitHub Actions attack in 2025–2026. Actions from trusted " +
			"publishers (built-in list plus `trusted-orgs`) are reported at `low`; branch refs are always at least `medium`. " +
			"A step action locked in the workflow lockfile (`.github/workflows/actions.lock`, written by `gh actions-lock`) counts as pinned: " +
			"the lockfile records its commit and repository ID. Reusable workflows are not covered by the caller's lockfile.",
		Remediation: "Pin to a full 40-character SHA with a version comment (`uses: owner/repo@<sha> # v1.2.3`); `wfguard fix --online` does this. " +
			"In a repository with a workflow lockfile, run `gh actions-lock` instead. Enable the organization policy that requires SHA pinning " +
			"(or \"Require lockfile\"), and let Dependabot update pins with a cooldown.",
		References: []string{"https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions#using-third-party-actions"},
		CWE:        []string{"CWE-829", "CWE-494"}, Scorecard: "Pinned-Dependencies", AutoFix: true,
	}
}

var branchRefRe = regexp.MustCompile(`^(main|master|develop|dev|trunk|latest|head|release|stable|nightly)$`)

var slsaTagRe = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

func (r UnpinnedAction) Check(c *Context) []findings.Finding {
	m := r.Meta()
	lock := c.Repo.Lockfile
	var out []findings.Finding
	for _, a := range remoteRefs(c.Repo) {
		ref := workflow.UsesRef(a.uses)
		if workflow.IsSHA(ref) {
			continue
		}
		repo := workflow.ActionRepo(a.uses)
		if len(c.Compromised.Lookup(repo)) > 0 {
			continue // compromised-action reports these at higher severity
		}
		// The SLSA generator's reusable workflows verify their own ref and
		// must be called by release tag; pinning them to a SHA breaks them.
		if a.step == nil && repo == "slsa-framework/slsa-github-generator" && slsaTagRe.MatchString(ref) {
			continue
		}
		if a.step != nil && lock.Locked(a.wf.Path, a.uses) {
			continue // pinned through the workflow lockfile
		}
		f := c.New(m, a.wf, a.job, a.step, a.pos)
		trusted := c.trusted(a.uses)
		branch := ref == "" || branchRefRe.MatchString(strings.ToLower(ref))
		switch {
		case branch:
			f.Severity = findings.Medium
			if !trusted {
				f.Severity = findings.High
			}
			f.Message = fmt.Sprintf("`%s` tracks branch `%s`; every push to it changes the code you run.", repo, ref)
		case trusted:
			f.Severity = findings.Low
			f.Message = fmt.Sprintf("`%s` is pinned to tag `%s` (trusted publisher).", repo, ref)
		default:
			f.Message = fmt.Sprintf("`%s` is pinned to mutable tag `%s` from a publisher outside the trusted list.", repo, ref)
		}
		f.Evidence = "uses: " + a.uses
		f.Fix = fmt.Sprintf("Pin to a commit SHA: `uses: %s@<40-char-sha> # %s`.", workflow.ActionName(a.uses), ref)
		switch {
		case a.step == nil:
			f.Message += " Reusable workflows are not covered by workflow lockfiles."
		case lock != nil:
			f.Message += " The workflow lockfile does not lock this reference."
			f.Fix = "Run `gh actions-lock` to add it to `.github/workflows/actions.lock`."
		}
		out = append(out, f)
	}
	return out
}

// ---- compromised-action -----------------------------------------------------

// CompromisedAction matches references against wfguard's curated list of
// actions whose tags or commits were hijacked.
type CompromisedAction struct{}

func (CompromisedAction) Meta() Meta {
	return Meta{
		ID: "compromised-action", Title: "Action with a known compromise",
		Category: CatSupplyChain, Severity: findings.High, Confidence: findings.ConfHigh,
		Summary: "The referenced action had its tags or commits hijacked in a documented incident.",
		Description: "wfguard ships a curated, offline list of compromised actions (extendable with `--compromised-db`). A reference to a known " +
			"malicious commit is critical; a mutable tag is high because it may still resolve to (or be moved back to) malicious code; a SHA " +
			"pin outside the known-bad set is reported at low so you can confirm it postdates the fix.",
		Remediation: "Pin to a SHA released after the incident (see the advisory), and if any workflow ran during the compromise window, " +
			"rotate every secret it could read and review logs for exfiltration.",
		CWE: []string{"CWE-506", "CWE-829"},
	}
}

func (r CompromisedAction) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	for _, a := range remoteRefs(c.Repo) {
		comps := c.Compromised.Lookup(workflow.ActionRepo(a.uses))
		if len(comps) == 0 {
			continue
		}
		ref := workflow.UsesRef(a.uses)
		for _, cp := range comps {
			f := c.New(m, a.wf, a.job, a.step, a.pos)
			bad := false
			for _, b := range cp.BadCommits {
				if strings.EqualFold(b, ref) {
					bad = true
				}
			}
			switch {
			case bad:
				f.Severity = findings.Critical
				f.Message = fmt.Sprintf("Pinned to a known-malicious commit of `%s` (%s).", workflow.ActionRepo(a.uses), cp.Date)
			case workflow.IsSHA(ref):
				f.Severity = findings.Low
				f.Confidence = findings.ConfMedium
				f.Message = fmt.Sprintf("`%s` was compromised on %s; this SHA pin is not on the known-bad list — confirm it postdates the fix.", workflow.ActionRepo(a.uses), cp.Date)
			default:
				f.Message = fmt.Sprintf("`%s` was compromised on %s and is referenced by mutable ref `%s`.", workflow.ActionRepo(a.uses), cp.Date, ref)
			}
			f.Message += " " + cp.Summary
			f.Evidence = "uses: " + a.uses + "\n# " + cp.URL
			f.Fix = "Pin to a post-incident commit SHA"
			if cp.FixedIn != "" {
				f.Fix += " (" + cp.FixedIn + " or later)"
			}
			f.Fix += " and rotate secrets exposed during the compromise window."
			out = append(out, f)
		}
	}
	return out
}

// ---- known-vulnerable-action (online) ---------------------------------------

// KnownVulnerableAction looks referenced action versions up in the GitHub
// Advisory Database.
type KnownVulnerableAction struct{}

func (KnownVulnerableAction) Meta() Meta {
	return Meta{
		ID: "known-vulnerable-action", Title: "Action version with a published advisory",
		Category: CatSupplyChain, Severity: findings.High, Confidence: findings.ConfHigh,
		Summary: "The referenced version falls inside a GitHub Security Advisory's vulnerable range.",
		Description: "wfguard resolves the version from the tag, the `# vX.Y.Z` comment next to a SHA pin, or (online) the tags pointing " +
			"at the pinned commit, then matches it against GHSA advisories for the `actions` ecosystem. Dependabot does not alert on SHA-pinned actions.",
		Remediation: "Upgrade to the first patched version listed in the advisory.",
		References:  []string{"https://github.com/advisories?query=ecosystem%3Aactions"},
		CWE:         []string{"CWE-1395"}, Online: true,
	}
}

func (r KnownVulnerableAction) Check(c *Context) []findings.Finding {
	m := r.Meta()
	cache := map[string][]advisory.Advisory{}
	var out []findings.Finding
	for _, a := range remoteRefs(c.Repo) {
		repo := workflow.ActionRepo(a.uses)
		advs, ok := cache[repo]
		if !ok {
			var err error
			advs, err = c.Online.Advisories(c.Ctx, repo)
			c.OnlineError(m.ID, err)
			cache[repo] = advs
		}
		if len(advs) == 0 {
			continue
		}
		version, how := actionVersion(c, a)
		for _, adv := range advs {
			affected, determinate := adv.Affects(version)
			if determinate && !affected {
				continue
			}
			f := c.New(m, a.wf, a.job, a.step, a.pos)
			f.Severity = ghsaSeverity(adv.Severity)
			id := adv.ID
			if adv.CVE != "" {
				id += " / " + adv.CVE
			}
			if determinate {
				f.Message = fmt.Sprintf("`%s` %s (%s) is affected by %s: %s", repo, version, how, id, adv.Summary)
			} else {
				f.Confidence = findings.ConfLow
				f.Message = fmt.Sprintf("Could not determine the version of `%s`; it has advisory %s: %s", repo, id, adv.Summary)
			}
			f.Evidence = "uses: " + a.uses + "\n# " + adv.URL
			f.Fix = "Upgrade to a patched version"
			var patched []string
			for _, v := range adv.Patched {
				if v != "" {
					patched = append(patched, v)
				}
			}
			if len(patched) > 0 {
				f.Fix += " (" + strings.Join(patched, ", ") + ")"
			}
			f.Fix += " and pin it by SHA."
			out = append(out, f)
		}
	}
	return out
}

func actionVersion(c *Context, a actionRef) (string, string) {
	ref := workflow.UsesRef(a.uses)
	if !workflow.IsSHA(ref) {
		return ref, "tag"
	}
	if _, ok := advisory.ParseVersion(a.comment); ok {
		return a.comment, "from pin comment"
	}
	if tags, err := c.Online.TagsForCommit(c.Ctx, workflow.ActionRepo(a.uses), ref); err == nil {
		for _, t := range tags {
			if _, ok := advisory.ParseVersion(t); ok {
				return t, "resolved from SHA"
			}
		}
	}
	return "", ""
}

func ghsaSeverity(s string) findings.Severity {
	switch strings.ToLower(s) {
	case "critical":
		return findings.Critical
	case "high":
		return findings.High
	case "moderate", "medium":
		return findings.Medium
	}
	return findings.Low
}

// ---- impostor-commit (online) -----------------------------------------------

// ImpostorCommit flags SHA pins that are not reachable from any branch or
// tag of the named repository — i.e. commits that only exist in a fork
// (GitHub serves fork commits under the parent's name).
type ImpostorCommit struct{}

func (ImpostorCommit) Meta() Meta {
	return Meta{
		ID: "impostor-commit", Title: "Pinned commit does not belong to the action's repository",
		Category: CatSupplyChain, Severity: findings.Critical, Confidence: findings.ConfHigh,
		Summary: "The SHA-pinned commit is not reachable from any branch or tag of the referenced repository.",
		Description: "GitHub's fork network lets `owner/repo@<sha>` resolve to a commit that only exists in a fork or an unmerged PR. " +
			"Attackers use this to slip a backdoored commit past reviewers who see a familiar repository name (xygeni-action, actions-cool).",
		Remediation: "Re-pin to a SHA taken from a tag or the default branch of the real repository.",
		References:  []string{"https://docs.zizmor.sh/audits/#impostor-commit"},
		CWE:         []string{"CWE-345", "CWE-506"}, Online: true,
	}
}

func (r ImpostorCommit) Check(c *Context) []findings.Finding {
	m := r.Meta()
	seen := map[string]bool{}
	var out []findings.Finding
	for _, a := range remoteRefs(c.Repo) {
		ref := workflow.UsesRef(a.uses)
		if !workflow.IsSHA(ref) {
			continue
		}
		repo := workflow.ActionRepo(a.uses)
		key := repo + "@" + ref
		reach, ok := seen[key]
		if !ok {
			r, err := c.Online.CommitReachable(c.Ctx, repo, ref)
			if err != nil {
				c.OnlineError(m.ID, err)
				continue
			}
			seen[key], reach = r, r
		}
		if reach {
			continue
		}
		f := c.New(m, a.wf, a.job, a.step, a.pos)
		f.Message = fmt.Sprintf("Commit %s is not on any branch or tag of `%s`; it likely comes from a fork.", ref[:12], repo)
		f.Evidence = "uses: " + a.uses
		f.Fix = "Re-pin to a commit from an official tag of " + repo + "."
		out = append(out, f)
	}
	return out
}

// ---- archived-action (online) -----------------------------------------------

// ArchivedAction flags actions whose repository is archived, renamed or gone.
type ArchivedAction struct{}

func (ArchivedAction) Meta() Meta {
	return Meta{
		ID: "archived-action", Title: "Action repository archived, moved or missing",
		Category: CatSupplyChain, Severity: findings.Medium, Confidence: findings.ConfHigh,
		Summary: "The action's repository is archived (unmaintained), was renamed (repojacking risk) or no longer exists.",
		Description: "Archived actions get no security fixes. A renamed or deleted owner/repo can be re-registered by anyone, who then " +
			"controls what the old name serves (repojacking).",
		Remediation: "Replace the action with a maintained alternative, or update the reference to the repository's current canonical name and pin by SHA.",
		CWE:         []string{"CWE-1104", "CWE-829"}, Online: true,
	}
}

func (r ArchivedAction) Check(c *Context) []findings.Finding {
	m := r.Meta()
	cache := map[string]*RepoInfo{}
	var out []findings.Finding
	for _, a := range remoteRefs(c.Repo) {
		repo := workflow.ActionRepo(a.uses)
		info, ok := cache[repo]
		if !ok {
			ri, err := c.Online.RepoInfo(c.Ctx, repo)
			if err != nil {
				c.OnlineError(m.ID, err)
				cache[repo] = nil
				continue
			}
			info = &ri
			cache[repo] = info
		}
		if info == nil {
			continue
		}
		f := c.New(m, a.wf, a.job, a.step, a.pos)
		switch {
		case !info.Exists && !info.OwnerExists:
			f.Severity = findings.High
			f.Message = fmt.Sprintf("The owner of `%s` does not exist; the name can be registered by anyone (repojacking).", repo)
		case !info.Exists:
			// GitHub answers 404 for private and internal repositories the
			// token cannot see, so this is not proof the action is gone.
			owner, _, _ := strings.Cut(repo, "/")
			if c.trusted(a.uses) || strings.EqualFold(owner, c.Repo.Owner) {
				continue
			}
			f.Severity, f.Confidence = findings.Low, findings.ConfLow
			f.Message = fmt.Sprintf("`%s` was not found: it is deleted, or private and not visible to this token.", repo)
		case info.FullName != "" && !strings.EqualFold(info.FullName, repo):
			f.Message = fmt.Sprintf("`%s` redirects to `%s`; the old name can be re-registered (repojacking).", repo, info.FullName)
		case info.Archived:
			f.Severity = findings.Low
			f.Message = fmt.Sprintf("`%s` is archived and receives no security fixes.", repo)
		default:
			continue
		}
		f.Evidence = "uses: " + a.uses
		f.Fix = "Replace or re-point the reference to a maintained, canonical repository."
		out = append(out, f)
	}
	return out
}

// ---- unpinned-image ---------------------------------------------------------

// UnpinnedImage flags container images not pinned by digest.
type UnpinnedImage struct{}

func (UnpinnedImage) Meta() Meta {
	return Meta{
		ID: "unpinned-image", Title: "Container image not pinned by digest",
		Category: CatSupplyChain, Severity: findings.Low, Confidence: findings.ConfHigh,
		Summary:     "`container:`, `services:` or `docker://` image referenced by tag instead of `@sha256:` digest.",
		Description: "Image tags are mutable. Workflow lockfiles do not cover container images. `latest` or untagged images are reported at medium.",
		Remediation: "Reference images by digest: `image: node:22@sha256:<digest>`.",
		CWE:         []string{"CWE-829", "CWE-494"}, Scorecard: "Pinned-Dependencies",
	}
}

func (r UnpinnedImage) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	check := func(wf *workflow.Workflow, j *workflow.Job, st *workflow.Step, image string, p workflow.Pos) {
		image = strings.TrimPrefix(image, "docker://")
		if image == "" || strings.Contains(image, "@sha256:") || strings.Contains(image, "${{") || image == "Dockerfile" || strings.HasSuffix(image, "Dockerfile") {
			return
		}
		f := c.New(m, wf, j, st, p)
		name := image[strings.LastIndex(image, "/")+1:]
		if !strings.Contains(name, ":") || strings.HasSuffix(image, ":latest") {
			f.Severity = findings.Medium
		}
		f.Message = fmt.Sprintf("Image `%s` is not pinned by digest.", image)
		f.Evidence = sourceLine(wf, p)
		f.Fix = "Pin the image with `@sha256:<digest>`."
		out = append(out, f)
	}
	for _, wf := range c.Repo.All() {
		if wf.IsAction() && wf.ActionImage != "" {
			check(wf, nil, nil, wf.ActionImage, workflow.Pos{Line: 1})
		}
		for _, j := range wf.Jobs {
			check(wf, j, nil, j.ContainerImage, j.ContainerImagePos)
			for _, s := range j.ServiceImages {
				check(wf, j, nil, s.Value, s.Pos)
			}
			for _, st := range j.Steps {
				if strings.HasPrefix(st.Uses, "docker://") {
					check(wf, j, st, st.Uses, st.UsesPos)
				}
			}
		}
	}
	return out
}

// ---- remote-script-execution ------------------------------------------------

// RemoteScriptExecution flags `curl | sh` style execution of unpinned
// remote code.
type RemoteScriptExecution struct{}

func (RemoteScriptExecution) Meta() Meta {
	return Meta{
		ID: "remote-script-execution", Title: "Remote script piped into an interpreter",
		Category: CatSupplyChain, Severity: findings.Medium, Confidence: findings.ConfHigh,
		Summary: "A script downloaded at run time is executed without integrity verification.",
		Description: "Whoever controls the URL (or a DNS/CDN in between) controls code running with the job's secrets. Unlike actions, these " +
			"downloads are invisible to pinning tools and lockfiles.",
		Remediation: "Download to a file, verify a pinned checksum or signature, then execute — or use a pinned action/package instead.",
		CWE:         []string{"CWE-494"}, Scorecard: "Pinned-Dependencies",
	}
}

var inlineCodeFlagRe = regexp.MustCompile(`^[ \t]+-(c|e|m|ne|pe|n|p)\b`)

var pipeShellRe = regexp.MustCompile(`(?i)\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(-E\s+)?(ba|z|da)?sh\b|\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(python3?|node|perl|ruby)\b|\b(ba)?sh\s+<\(\s*(curl|wget)|\b(iex|Invoke-Expression)\b[^\n]*(DownloadString|iwr|Invoke-WebRequest|irm|Invoke-RestMethod)`)

func (r RemoteScriptExecution) Check(c *Context) []findings.Finding {
	m := r.Meta()
	var out []findings.Finding
	forEachStep(c.Repo, func(wf *workflow.Workflow, j *workflow.Job, st *workflow.Step) {
		if !st.IsRun() {
			return
		}
		var loc []int
		for _, l := range pipeShellRe.FindAllStringIndex(st.Run, -1) {
			// `curl ... | python3 -c '...'` (or node -e, perl -ne, ...) runs
			// inline code over the response as data; it does not execute it.
			if !inlineCodeFlagRe.MatchString(st.Run[l[1]:]) {
				loc = l
				break
			}
		}
		if loc == nil {
			return
		}
		p := wf.PosIn(st.RunNode, loc[0])
		f := c.New(m, wf, j, st, p)
		f.Message = "Executes a remotely fetched script without verifying its integrity."
		f.Evidence = excerpt(st.Run[loc[0]:loc[1]], 160)
		f.Fix = "Pin the download (version + checksum) or use a pinned action."
		out = append(out, f)
	})
	return out
}

// ---- missing-lockfile -------------------------------------------------------

// MissingLockfile reports repositories that use remote actions without a
// workflow lockfile.
type MissingLockfile struct{}

func (MissingLockfile) Meta() Meta {
	return Meta{
		ID: "missing-lockfile", Title: "No workflow lockfile",
		Category: CatSupplyChain, Severity: findings.Low, Confidence: findings.ConfHigh,
		Summary: "The repository uses remote actions but has no `.github/workflows/actions.lock`.",
		Description: "Workflow lockfiles record the resolved commit (and owner/repo IDs) of every action, including transitive ones inside " +
			"composite actions, and can be enforced by the \"Require lockfile\" policy. They protect against tag poisoning without hand-pinning " +
			"every reference. Lockfiles do not cover reusable workflows, local actions or container images.",
		Remediation: "Install the GitHub CLI extension (`gh extension install github/gh-actions-lock`), run `gh actions-lock` to generate the lockfile, " +
			"commit it, and gate CI on `gh actions-lock --verify`. Lockfiles cover step actions, not reusable workflow calls.",
		References: []string{"https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available/"},
		CWE:        []string{"CWE-829"},
	}
}

func (r MissingLockfile) Check(c *Context) []findings.Finding {
	if c.Repo.Files[workflow.LockfilePath] || len(c.Repo.Workflows) == 0 {
		return nil
	}
	refs := remoteRefs(c.Repo)
	if len(refs) == 0 {
		return nil
	}
	m := r.Meta()
	f := c.New(m, c.Repo.Workflows[0], nil, nil, workflow.Pos{Line: 1, Col: 1})
	f.Message = fmt.Sprintf("%d remote action reference(s) are resolved without a workflow lockfile.", len(refs))
	f.Fix = "Generate `.github/workflows/actions.lock` with `gh actions-lock` (extension github/gh-actions-lock) and verify it in CI with `gh actions-lock --verify`."
	return []findings.Finding{f}
}
