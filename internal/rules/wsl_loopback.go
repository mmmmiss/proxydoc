package rules

import (
	"fmt"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// WSLLoopbackRule (R006) detects WSL2 environments where shell or git proxy variables target
// a refused loopback port (common in WSL2 NAT mode when the proxy client runs on the Windows host).
type WSLLoopbackRule struct{}

func (WSLLoopbackRule) ID() string { return "R006" }

func (WSLLoopbackRule) Evaluate(snap model.Snapshot) []model.Finding {
	if snap.TUNRoute == nil || !snap.TUNRoute.IsWSL2 {
		return nil
	}

	var evidence []string
	var addrs []string
	seenAddr := make(map[string]bool)

	if snap.ShellEnv != nil {
		for _, v := range snap.ShellEnv.Vars {
			if v.Endpoint == nil || !v.Endpoint.IsLoopback() {
				continue
			}
			if effectiveDialStatus(*v.Endpoint) != model.DialStatusRefused {
				continue
			}
			addr := v.Endpoint.Addr()
			if addr != "" && !seenAddr[addr] {
				seenAddr[addr] = true
				addrs = append(addrs, addr)
			}
			ev := fmt.Sprintf("env:%s=%s (port closed inside WSL2)", v.Key, v.Endpoint.DisplayURL())
			if v.Origin != "" {
				ev += " <- " + v.Origin
			}
			evidence = append(evidence, ev)
		}
	}

	if snap.GitConfig != nil {
		for _, entry := range snap.GitConfig.Entries {
			if entry.Disabled || !entry.Endpoint.IsLoopback() {
				continue
			}
			if effectiveDialStatus(entry.Endpoint) != model.DialStatusRefused {
				continue
			}
			addr := entry.Endpoint.Addr()
			if addr != "" && !seenAddr[addr] {
				seenAddr[addr] = true
				addrs = append(addrs, addr)
			}
			evidence = append(evidence, fmt.Sprintf("%s: %s=%s (port closed inside WSL2)", entry.FilePath, entry.Key, entry.Endpoint.DisplayURL()))
		}
	}

	if len(evidence) == 0 {
		return nil
	}

	return []model.Finding{{
		RuleID:    "R006",
		Severity:  model.SeverityConflict,
		Title:     "WSL2 Loopback Proxy Isolated",
		RootCause: fmt.Sprintf("Running inside WSL2 while proxy targets refused loopback address (%s). Under WSL2 NAT networking, 127.0.0.1 refers to the WSL2 VM rather than the Windows host proxy client.", strings.Join(addrs, ", ")),
		Evidence:  evidence,
		FixCommands: []string{
			`# Option 1 (Windows 11 22H2+): Add 'networkingMode=mirrored' under [wsl2] in %USERPROFILE%\.wslconfig, then run 'wsl --shutdown'`,
			`# Option 2: Point proxy to the Windows host IP (and enable 'Allow LAN' in your Windows proxy client)`,
		},
	}}
}
