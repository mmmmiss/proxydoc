package rules

import (
	"sort"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// Rule evaluates a read-only Snapshot and returns zero or more deterministic Findings.
type Rule interface {
	ID() string
	Evaluate(snap model.Snapshot) []model.Finding
}

// DefaultRules returns the built-in conflict detection rules.
func DefaultRules() []Rule {
	return []Rule{
		DeadPortRule{},
		TUNEnvConflictRule{},
		CaseShadowingRule{},
		GitOverrideRule{},
		NoProxyLeakRule{},
		WSLLoopbackRule{},
		ToolOverrideRule{},
	}
}

// Evaluate runs all rules against snap, sorts findings deterministically, and computes Summary.
func Evaluate(snap model.Snapshot, rules []Rule) ([]model.Finding, model.Summary) {
	findings := make([]model.Finding, 0)
	for _, r := range rules {
		findings = append(findings, r.Evaluate(snap)...)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		si := severityRank(findings[i].Severity)
		sj := severityRank(findings[j].Severity)
		if si != sj {
			return si < sj
		}
		return findings[i].RuleID < findings[j].RuleID
	})

	summary := model.Summary{
		Status: model.SeverityOK,
	}
	for _, f := range findings {
		switch f.Severity {
		case model.SeverityConflict:
			summary.ConflictCount++
		case model.SeverityWarn:
			summary.WarnCount++
		}
	}
	if summary.ConflictCount > 0 {
		summary.Status = model.SeverityConflict
	} else if summary.WarnCount > 0 {
		summary.Status = model.SeverityWarn
	}

	return findings, summary
}

func severityRank(s model.Severity) int {
	switch s {
	case model.SeverityConflict:
		return 0
	case model.SeverityWarn:
		return 1
	default:
		return 2
	}
}
