package rules

import (
	"fmt"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// GitOverrideRule (R004) detects effective Git proxy configurations pointing to a dead port
// or silently overriding the active system proxy / TUN-only setup.
type GitOverrideRule struct{}

func (GitOverrideRule) ID() string { return "R004" }

func (GitOverrideRule) Evaluate(snap model.Snapshot) []model.Finding {
	if snap.GitConfig == nil || len(snap.GitConfig.Entries) == 0 {
		return nil
	}

	// Git applies last-wins precedence per key; an empty override disables earlier entries for that key.
	effective := make(map[string]model.GitProxyEntry)
	var keyOrder []string
	for _, entry := range snap.GitConfig.Entries {
		lk := strings.ToLower(entry.Key)
		if _, seen := effective[lk]; !seen {
			keyOrder = append(keyOrder, lk)
		}
		effective[lk] = entry
	}

	var findings []model.Finding
	for _, lk := range keyOrder {
		entry := effective[lk]
		if entry.Disabled {
			continue
		}
		ep := entry.Endpoint
		st := effectiveDialStatus(ep)
		if st == model.DialStatusRefused {
			findings = append(findings, model.Finding{
				RuleID:      "R004",
				Severity:    model.SeverityConflict,
				Title:       "Git Silent Proxy Override",
				RootCause:   fmt.Sprintf("%s overrides network routing with a closed proxy (%s).", entry.FilePath, ep.Addr()),
				Evidence:    []string{fmt.Sprintf("%s: %s=%s (port closed)", entry.FilePath, entry.Key, ep.DisplayURL())},
				FixCommands: []string{gitUnsetCommand(entry)},
			})
			continue
		}
		if st == model.DialStatusTimeout || st == model.DialStatusError {
			continue
		}

		if snap.SystemProxy != nil && snap.SystemProxy.Enabled {
			if !matchesAnyEndpoint(ep, snap.SystemProxy.Endpoints) {
				findings = append(findings, model.Finding{
					RuleID:      "R004",
					Severity:    model.SeverityWarn,
					Title:       "Git Proxy Mismatch with System Proxy",
					RootCause:   fmt.Sprintf("%s configures %s=%s, which differs from the active System Proxy.", entry.FilePath, entry.Key, ep.DisplayURL()),
					Evidence:    []string{fmt.Sprintf("%s: %s=%s", entry.FilePath, entry.Key, ep.DisplayURL())},
					FixCommands: []string{gitUnsetCommand(entry)},
				})
			}
			continue
		}

		if snap.TUNRoute != nil && snap.TUNRoute.Active {
			findings = append(findings, model.Finding{
				RuleID:      "R004",
				Severity:    model.SeverityWarn,
				Title:       "Git Silent Proxy Override",
				RootCause:   fmt.Sprintf("Active TUN mode is routing traffic, but %s forces Git through %s.", entry.FilePath, ep.DisplayURL()),
				Evidence:    []string{fmt.Sprintf("%s: %s=%s", entry.FilePath, entry.Key, ep.DisplayURL())},
				FixCommands: []string{gitUnsetCommand(entry)},
			})
		}
	}
	return findings
}

func matchesAnyEndpoint(target model.ProxyEndpoint, list []model.ProxyEndpoint) bool {
	for _, item := range list {
		if target.SameLoopbackTarget(item) {
			return true
		}
		if target.Host != "" && target.Port > 0 && target.Host == item.Host && target.Port == item.Port {
			return true
		}
		if target.Normalized() != "" && target.Normalized() == item.Normalized() {
			return true
		}
	}
	return false
}

func gitUnsetCommand(entry model.GitProxyEntry) string {
	key := entry.Key
	if strings.ContainsAny(key, ":/ ") {
		key = fmt.Sprintf("%q", key)
	}
	if entry.IsIncluded && entry.FilePath != "" {
		return fmt.Sprintf("git config --file %q --unset %s", entry.FilePath, key)
	}
	scopeFlag := "--global"
	switch entry.Scope {
	case "local":
		scopeFlag = "--local"
	case "worktree":
		scopeFlag = "--worktree"
	case "system":
		scopeFlag = "--system"
	}
	return fmt.Sprintf("git config %s --unset %s", scopeFlag, key)
}
