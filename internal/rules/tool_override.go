package rules

import (
	"fmt"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// ToolOverrideRule (R007) detects developer toolchain proxy configurations (npm, pnpm, Docker, pip)
// that point to a dead loopback port or conflict with the active system proxy / TUN routing.
type ToolOverrideRule struct{}

func (ToolOverrideRule) ID() string { return "R007" }

func (ToolOverrideRule) Evaluate(snap model.Snapshot) []model.Finding {
	if snap.ToolConfig == nil || len(snap.ToolConfig.Entries) == 0 {
		return nil
	}

	var findings []model.Finding
	for _, entry := range snap.ToolConfig.Entries {
		ep := entry.Endpoint
		st := effectiveDialStatus(ep)
		if st == model.DialStatusRefused {
			findings = append(findings, model.Finding{
				RuleID:      "R007",
				Severity:    model.SeverityConflict,
				Title:       "Toolchain Dead Proxy Config",
				RootCause:   fmt.Sprintf("%s (%s) points to loopback proxy %s, which refused TCP connection.", entry.Tool, entry.Origin, ep.Addr()),
				Evidence:    []string{fmt.Sprintf("%s %s=%s (%s) -> port closed", entry.Tool, entry.Key, ep.DisplayURL(), entry.Origin)},
				FixCommands: toolFixCommands(entry),
			})
			continue
		}
		if st == model.DialStatusTimeout || st == model.DialStatusError {
			continue
		}

		if snap.SystemProxy != nil && snap.SystemProxy.Enabled {
			if !matchesAnyEndpoint(ep, snap.SystemProxy.Endpoints) {
				findings = append(findings, model.Finding{
					RuleID:      "R007",
					Severity:    model.SeverityWarn,
					Title:       "Toolchain Proxy Mismatch with System Proxy",
					RootCause:   fmt.Sprintf("%s (%s) configures %s=%s, which differs from the active System Proxy.", entry.Tool, entry.Origin, entry.Key, ep.DisplayURL()),
					Evidence:    []string{fmt.Sprintf("%s %s=%s (%s)", entry.Tool, entry.Key, ep.DisplayURL(), entry.Origin)},
					FixCommands: toolFixCommands(entry),
				})
			}
			continue
		}

		if snap.TUNRoute != nil && snap.TUNRoute.Active {
			findings = append(findings, model.Finding{
				RuleID:      "R007",
				Severity:    model.SeverityWarn,
				Title:       "Toolchain Silent Proxy Override",
				RootCause:   fmt.Sprintf("Active TUN mode is routing traffic, but %s (%s) forces requests through %s.", entry.Tool, entry.Origin, ep.DisplayURL()),
				Evidence:    []string{fmt.Sprintf("%s %s=%s (%s)", entry.Tool, entry.Key, ep.DisplayURL(), entry.Origin)},
				FixCommands: toolFixCommands(entry),
			})
		}
	}
	return findings
}

func toolFixCommands(entry model.ToolProxyEntry) []string {
	if strings.HasPrefix(entry.Origin, "env:") {
		return []string{"unset " + shellArg(entry.Key)}
	}
	switch entry.Tool {
	case "npm":
		return []string{
			fmt.Sprintf("npm config delete %s", shellArg(entry.Key)),
			fmt.Sprintf("# Or remove setting at %s", entry.Origin),
		}
	case "pnpm":
		return []string{
			fmt.Sprintf("# Remove %s setting at %s", entry.Key, entry.Origin),
		}
	case "docker":
		return []string{
			fmt.Sprintf("# Remove %s from %s", entry.Key, entry.Origin),
		}
	case "pip":
		return []string{
			fmt.Sprintf("# Remove proxy setting in %s", entry.Origin),
		}
	default:
		return []string{
			fmt.Sprintf("# Remove %s from %s", entry.Key, entry.Origin),
		}
	}
}
