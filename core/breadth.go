package core

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Subject breadth scoring.

// Breadth is how much a subject pattern admits.
type Breadth int

const (
	// BreadthExact admits one workload. No wildcards.
	BreadthExact Breadth = iota
	// BreadthInfo has an interior wildcard: narrower than it looks, but worth seeing.
	BreadthInfo
	// BreadthMedium admits every ref, tag and event of one repository — including pull_request, which a fork reaches.
	BreadthMedium
	// BreadthHigh admits every repository in an organisation, or every ServiceAccount in a cluster, including ones that do not exist yet.
	BreadthHigh
	// BreadthCritical admits any tenant of the issuer.
	BreadthCritical
)

func (b Breadth) String() string {
	switch b {
	case BreadthCritical:
		return "critical"
	case BreadthHigh:
		return "high"
	case BreadthMedium:
		return "medium"
	case BreadthInfo:
		return "info"
	default:
		return "exact"
	}
}

// BreadthAssessment is a scored subject with the reasoning attached.
type BreadthAssessment struct {
	// Subject is the pattern as written.
	Subject string `json:"subject"`
	// Breadth is the score.
	Breadth Breadth `json:"-"`
	// BreadthText is Breadth for JSON consumers.
	BreadthText string `json:"breadth"`
	// Admits says what this pattern lets in, concretely.
	Admits string `json:"admits"`
	// Advice is what to do about it, or empty when there is nothing to fix.
	Advice string `json:"advice,omitempty"`
}

// NeedsJustification reports whether a subject is broad enough that creating it should be a deliberate, recorded act rather than a default.
func (a BreadthAssessment) NeedsJustification() bool { return a.Breadth >= BreadthCritical }

func assess(subject string, b Breadth, admits, advice string) BreadthAssessment {
	return BreadthAssessment{Subject: subject, Breadth: b, BreadthText: b.String(), Admits: admits, Advice: advice}
}

// ScoreSubject grades how much a subject pattern admits.
func ScoreSubject(subject string) BreadthAssessment {
	trimmed := strings.TrimSpace(subject)

	if trimmed == "" {
		return assess(subject, BreadthCritical,
			"every workload this issuer will ever mint a token for — there is no subject "+
				"condition at all",
			"add a subject condition. The audience does not narrow anything: it is chosen "+
				"by the token requester, and for the common issuers it is a well-known constant")
	}

	// Pins nothing at all.
	if isUnscoped(trimmed) {
		return assess(subject, BreadthCritical,
			"every workload this issuer will ever mint a token for",
			"pin the subject to the workload you mean")
	}

	if !strings.ContainsAny(trimmed, "*?") {
		return assess(subject, BreadthExact,
			"exactly one workload",
			"")
	}

	segments := strings.Split(trimmed, ":")

	// A wildcard in the FIRST segment of a namespaced subject leaves the tenant unpinned.
	if len(segments) > 1 && strings.ContainsAny(segments[0], "*?") {
		return assess(subject, BreadthCritical,
			"any tenant of this issuer — the leading segment is a wildcard, and the common "+
				"issuers run ONE issuer across every tenant on the platform",
			"pin the leading segment to your own tenant")
	}

	// "repo:*" — one segment pinned, the rest wide. Same conclusion.
	if len(segments) == 2 && strings.Trim(segments[1], "*?") == "" {
		return assess(subject, BreadthCritical,
			"every repository of every organisation on this issuer",
			"pin the organisation and repository: repo:<org>/<repo>:ref:refs/heads/<branch>")
	}

	if a, ok := scoreNamespaceWildcard(subject, segments); ok {
		return a
	}

	// A trailing ":*" on an otherwise-pinned subject.
	if strings.HasSuffix(trimmed, ":*") {
		return assess(subject, BreadthMedium,
			"every branch, tag and event of this workload, including pull_request — which a "+
				"pull request from a FORK reaches",
			"pin the final segment: :ref:refs/heads/main for a branch, or "+
				":environment:production for an environment")
	}

	return assess(subject, BreadthInfo,
		"more than one workload, through an interior wildcard",
		"confirm the wildcard admits only what you intend")
}

// scoreNamespaceWildcard handles a wildcard in a middle segment, which is where "every repo in the org" and "every ServiceAccount in the cluster" live.
func scoreNamespaceWildcard(subject string, segments []string) (BreadthAssessment, bool) {
	// system:serviceaccount:<namespace>:<name> — a wildcard in either position admits every ServiceAccount in a namespace, or in the whole cluster.
	if len(segments) >= 4 && segments[0] == "system" && segments[1] == "serviceaccount" {
		nsWild := strings.ContainsAny(segments[2], "*?")
		nameWild := strings.ContainsAny(segments[3], "*?")
		switch {
		case nsWild && nameWild:
			return assess(subject, BreadthHigh,
				"every ServiceAccount in every namespace of this cluster, including ones "+
					"created later",
				"pin the namespace and the ServiceAccount name"), true
		case nsWild:
			return assess(subject, BreadthHigh,
				"a ServiceAccount of that name in EVERY namespace, including namespaces "+
					"created later",
				"pin the namespace"), true
		case nameWild:
			return assess(subject, BreadthHigh,
				"every ServiceAccount in that namespace, including ones created later",
				"pin the ServiceAccount name"), true
		}
		return BreadthAssessment{}, false
	}

	// <kind>:<owner>/<name>:… (repo:org/repo, project_path:group/project) — the owner is the tenant. A wildcard there, even a partial one ("myorg*" also matches "myorg-evil", which anyone can register), admits other tenants of a shared issuer no matter how tightly the rest is pinned.
	if len(segments) >= 2 && strings.ContainsAny(segments[1], "*?") {
		owner, _, hasSlash := strings.Cut(segments[1], "/")
		if strings.ContainsAny(owner, "*?") {
			return assess(subject, BreadthCritical,
				"organisations other than yours — the owner segment is a wildcard, and the "+
					"common issuers run ONE issuer across every tenant on the platform",
				"pin the owner exactly: repo:<org>/<repo>:ref:refs/heads/<branch>"), true
		}
		if segments[0] == "repo" && hasSlash {
			return assess(subject, BreadthHigh,
				fmt.Sprintf("every repository in the %q organisation, including repositories "+
					"created later and repositories transferred in", owner),
				"pin the repository, or create one role per repository"), true
		}
	}
	return BreadthAssessment{}, false
}

// SharedIssuerNote is context worth carrying next to a broad subject.
const SharedIssuerNote = "AWS's shared-IdP guardrail requires only that `sub` be EVALUATED, not that " +
	"it be narrow, and does not apply to roles created before June 2025"

// SubjectBreadthValidator reports how much each subject in the live trust admits.
type SubjectBreadthValidator struct {
	source TrustPolicySource
}

func NewSubjectBreadthValidator(source TrustPolicySource) *SubjectBreadthValidator {
	return &SubjectBreadthValidator{source: source}
}

func (v *SubjectBreadthValidator) ID() string   { return "subject_breadth" }
func (v *SubjectBreadthValidator) Name() string { return "Subject Breadth" }
func (v *SubjectBreadthValidator) Description() string {
	return "Scores how much each trusted subject admits"
}

// Validate scores every subject in the live trust policy.
func (v *SubjectBreadthValidator) Validate(ctx context.Context, ref MechanismRef) ValidationCheck {
	start := time.Now()
	check := NewCheck(v, SeverityWarning)

	if v.source == nil {
		return check.done(start, CheckStatusSkipped, "subject breadth was NOT scored: no trust policy source is configured",
			"Inspect the trust policy's subject conditions by hand.")
	}

	live, err := v.source.TrustPolicy(ctx, ref)
	if err != nil || live == nil {
		if err != nil {
			check.Evidence["error"] = err.Error()
		}
		return check.done(start, CheckStatusSkipped, "subject breadth was NOT scored: the live trust policy could not be read",
			"Inspect the trust policy's subject conditions by hand.")
	}

	if len(live.Subjects) == 0 {
		// No condition at all is the widest possible subject, and TrustPolicyMatchValidator already fails on it — so this reports the breadth without also failing, rather than double-counting one problem as two failures.
		a := ScoreSubject("")
		check.Severity = SeverityCritical
		check.Evidence["breadth"] = a.BreadthText
		return check.done(start, CheckStatusFailed, "no subject condition: "+a.Admits, a.Advice)
	}

	var worst BreadthAssessment
	var messages []string
	assessments := make([]BreadthAssessment, 0, len(live.Subjects))
	for _, s := range live.Subjects {
		a := ScoreSubject(s)
		assessments = append(assessments, a)
		if a.Breadth > worst.Breadth {
			worst = a
		}
		if a.Breadth > BreadthExact {
			messages = append(messages, fmt.Sprintf("%q (%s) admits %s", s, a.Breadth, a.Admits))
		}
	}
	check.Evidence["subjects"] = assessments

	if worst.Breadth == BreadthExact {
		return check.done(start, CheckStatusPassed, "every trusted subject names exactly one workload", "")
	}

	// The severity, not the status, is what grades this.
	check.Severity = severityForBreadth(worst.Breadth)
	return check.done(start, CheckStatusFailed, strings.Join(messages, "; "), worst.Advice+". "+SharedIssuerNote)
}

// severityForBreadth maps a breadth score onto the validation severity scale.
func severityForBreadth(b Breadth) Severity {
	switch b {
	case BreadthCritical:
		return SeverityCritical
	case BreadthHigh:
		return SeverityError
	case BreadthMedium:
		return SeverityWarning
	default:
		return SeverityInfo
	}
}
