package rules

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// NoProxyLeakRule (R005) warns when explicit proxy env vars are active without loopback bypasses in NO_PROXY.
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

	combined := combineNoProxy(snap.ShellEnv.NoProxyLC, snap.ShellEnv.NoProxyUC, snap.ShellEnv.NoProxy)
	tokens := parseNoProxyTokens(combined)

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

	if len(missing) == 0 {
		return nil
	}

	var evidence []string
	if combined == "" {
		evidence = append(evidence, "NO_PROXY/no_proxy is unset")
	} else {
		evidence = append(evidence, fmt.Sprintf("NO_PROXY=%q is missing: %s", combined, strings.Join(missing, ", ")))
	}

	newVal := buildNoProxyValue(combined, missing)
	fixes := buildNoProxyFixes(snap.ShellEnv, newVal)
	return []model.Finding{{
		RuleID:      "R005",
		Severity:    model.SeverityWarn,
		Title:       "NO_PROXY Loopback Leak",
		RootCause:   "Localhost addresses are missing from NO_PROXY; tools that do not automatically bypass loopback may route requests to local dev servers, databases, or local LLM servers (Ollama/vLLM) through the proxy.",
		Evidence:    evidence,
		FixCommands: fixes,
	}}
}

func buildNoProxyFixes(se *model.ShellEnvData, newVal string) []string {
	hasLC := strings.TrimSpace(se.NoProxyLC) != ""
	hasUC := strings.TrimSpace(se.NoProxyUC) != ""
	if hasLC && !hasUC {
		return []string{fmt.Sprintf("export no_proxy=%q", newVal)}
	}
	if hasLC && hasUC {
		return []string{
			fmt.Sprintf("export NO_PROXY=%q", newVal),
			fmt.Sprintf("export no_proxy=%q", newVal),
		}
	}
	return []string{fmt.Sprintf("export NO_PROXY=%q", newVal)}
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

func combineNoProxy(vals ...string) string {
	seen := make(map[string]bool)
	var out []string
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			t := strings.TrimSpace(part)
			if t == "" {
				continue
			}
			low := strings.ToLower(t)
			if !seen[low] {
				seen[low] = true
				out = append(out, t)
			}
		}
	}
	return strings.Join(out, ",")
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
