package rules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// CaseShadowingRule (R003) detects conflicting lowercase and uppercase proxy environment variables.
type CaseShadowingRule struct{}

func (CaseShadowingRule) ID() string { return "R003" }

var casePairs = [][2]string{
	{"http_proxy", "HTTP_PROXY"},
	{"https_proxy", "HTTPS_PROXY"},
	{"all_proxy", "ALL_PROXY"},
	{"no_proxy", "NO_PROXY"},
}

func (CaseShadowingRule) Evaluate(snap model.Snapshot) []model.Finding {
	if snap.ShellEnv == nil || len(snap.ShellEnv.Vars) == 0 {
		return nil
	}

	byKey := make(map[string]model.EnvVarEntry, len(snap.ShellEnv.Vars))
	for _, v := range snap.ShellEnv.Vars {
		byKey[v.Key] = v
	}

	var findings []model.Finding
	for _, pair := range casePairs {
		lc, hasLC := byKey[pair[0]]
		uc, hasUC := byKey[pair[1]]
		if !hasLC || !hasUC {
			continue
		}

		lcNorm := normalizeEnvVar(lc)
		ucNorm := normalizeEnvVar(uc)
		if lcNorm == ucNorm {
			continue
		}

		sev := model.SeverityConflict
		if pair[0] == "no_proxy" {
			sev = model.SeverityWarn
		}

		findings = append(findings, model.Finding{
			RuleID:   "R003",
			Severity: sev,
			Title:    fmt.Sprintf("Env Case Shadowing (%s vs %s)", pair[0], pair[1]),
			RootCause: fmt.Sprintf(
				"Both %s and %s are set to different values; Go, curl, Node, and Python disagree on lowercase vs uppercase precedence, causing tool-by-tool split-brain.",
				pair[0], pair[1],
			),
			Evidence: []string{
				formatEnvEvidence(lc),
				formatEnvEvidence(uc),
			},
			FixCommands: smartCaseFix(lc, uc),
		})
	}
	return findings
}

func smartCaseFix(lc, uc model.EnvVarEntry) []string {
	if lc.Endpoint != nil && uc.Endpoint != nil {
		lcSt := effectiveDialStatus(*lc.Endpoint)
		ucSt := effectiveDialStatus(*uc.Endpoint)
		if lcSt == model.DialStatusListening && ucSt == model.DialStatusRefused {
			return []string{fmt.Sprintf("unset %s  # Keep listening %s", uc.Key, lc.Key)}
		}
		if ucSt == model.DialStatusListening && lcSt == model.DialStatusRefused {
			return []string{fmt.Sprintf("unset %s  # Keep listening %s", lc.Key, uc.Key)}
		}
	}
	return []string{
		fmt.Sprintf("unset %s  # Or align %s and %s to the same value", uc.Key, lc.Key, uc.Key),
	}
}

func normalizeEnvVar(v model.EnvVarEntry) string {
	if v.Endpoint != nil {
		return v.Endpoint.Normalized()
	}
	seen := make(map[string]bool)
	var items []string
	for _, part := range strings.Split(v.Value, ",") {
		t := strings.ToLower(strings.TrimSpace(part))
		if t != "" && !seen[t] {
			seen[t] = true
			items = append(items, t)
		}
	}
	sort.Strings(items)
	return strings.Join(items, ",")
}

func formatEnvEvidence(v model.EnvVarEntry) string {
	val := v.Value
	if v.Endpoint != nil {
		val = v.Endpoint.DisplayURL()
	}
	if v.Origin != "" {
		return fmt.Sprintf("%s=%s <- %s", v.Key, val, v.Origin)
	}
	return fmt.Sprintf("%s=%s", v.Key, val)
}
