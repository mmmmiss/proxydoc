package rules

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// NoProxyLeakRule (R005) advises when explicit proxy env vars are set without complete loopback bypass entries.
type NoProxyLeakRule struct{}

func (NoProxyLeakRule) ID() string { return "R005" }

var (
	loopbackIPv4 = netip.MustParseAddr("127.0.0.1")
	loopbackIPv6 = netip.MustParseAddr("::1")
)

func (NoProxyLeakRule) Evaluate(snap model.Snapshot) []model.Finding {
	if snap.ShellEnv == nil || len(snap.ShellEnv.Endpoints) == 0 {
		return nil
	}

	rawUC := strings.TrimSpace(snap.ShellEnv.NoProxyUC)
	rawLC := strings.TrimSpace(snap.ShellEnv.NoProxyLC)
	hasUC := rawUC != ""
	hasLC := rawLC != ""

	// Fallback if a caller only populated legacy NoProxy field.
	if !hasUC && !hasLC && strings.TrimSpace(snap.ShellEnv.NoProxy) != "" {
		rawUC = strings.TrimSpace(snap.ShellEnv.NoProxy)
		hasUC = true
	}

	if !hasUC && !hasLC {
		const defVal = "localhost,127.0.0.1,::1"
		return []model.Finding{{
			RuleID:    "R005",
			Severity:  model.SeverityWarn,
			Title:     "NO_PROXY Missing Loopback Bypass",
			RootCause: "Neither NO_PROXY nor no_proxy is set (configuration omission, not proof of an active leak). Clients differ in whether they bypass loopback automatically and in which variable case they read.",
			Evidence:  []string{"NO_PROXY is unset", "no_proxy is unset"},
			FixCommands: []string{
				"export NO_PROXY=" + shellQuote(defVal),
				"export no_proxy=" + shellQuote(defVal),
			},
		}}
	}

	var evidence []string
	var fixes []string

	if hasUC {
		if missingUC := missingLoopbackTokens(rawUC); len(missingUC) > 0 {
			evidence = append(evidence, fmt.Sprintf("NO_PROXY=%q is missing: %s", rawUC, strings.Join(missingUC, ", ")))
			fixes = append(fixes, "export NO_PROXY="+shellQuote(buildNoProxyValue(rawUC, missingUC)))
		}
	}
	if hasLC {
		if missingLC := missingLoopbackTokens(rawLC); len(missingLC) > 0 {
			evidence = append(evidence, fmt.Sprintf("no_proxy=%q is missing: %s", rawLC, strings.Join(missingLC, ", ")))
			fixes = append(fixes, "export no_proxy="+shellQuote(buildNoProxyValue(rawLC, missingLC)))
		}
	}

	if len(evidence) == 0 {
		return nil
	}

	return []model.Finding{{
		RuleID:      "R005",
		Severity:    model.SeverityWarn,
		Title:       "NO_PROXY Missing Loopback Bypass",
		RootCause:   "Loopback bypass entries are missing in the configured NO_PROXY/no_proxy variable(s) (configuration omission, not proof of an active leak). Clients differ in automatic loopback bypass behavior and uppercase vs lowercase precedence.",
		Evidence:    evidence,
		FixCommands: fixes,
	}}
}

func missingLoopbackTokens(val string) []string {
	tokens := parseNoProxyTokens(val)
	if tokens["*"] {
		return nil
	}

	hasLocalhost := tokens["localhost"]
	hasIPv4Loop := tokens["127.0.0.1"] || cidrCoversAddr(tokens, loopbackIPv4)
	hasIPv6Loop := tokens["::1"] || tokens["[::1]"] || cidrCoversAddr(tokens, loopbackIPv6)

	var missing []string
	if !hasLocalhost {
		missing = append(missing, "localhost")
	}
	if !hasIPv4Loop {
		missing = append(missing, "127.0.0.1")
	}
	if !hasIPv6Loop {
		missing = append(missing, "::1")
	}
	return missing
}

func cidrCoversAddr(tokens map[string]bool, target netip.Addr) bool {
	for tok := range tokens {
		if !strings.Contains(tok, "/") {
			continue
		}
		if p, err := netip.ParsePrefix(tok); err == nil && p.Contains(target) {
			return true
		}
	}
	return false
}

func parseNoProxyTokens(val string) map[string]bool {
	tokens := make(map[string]bool)
	for _, part := range strings.Split(val, ",") {
		t := strings.ToLower(strings.TrimSpace(part))
		if t != "" {
			tokens[t] = true
		}
	}
	return tokens
}

func buildNoProxyValue(existing string, missing []string) string {
	if existing == "" {
		return strings.Join(missing, ",")
	}
	return existing + "," + strings.Join(missing, ",")
}
