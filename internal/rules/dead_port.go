package rules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// DeadPortRule (R001) detects loopback proxy endpoints that refuse TCP connections
// or time out during local probing.
type DeadPortRule struct{}

func (DeadPortRule) ID() string { return "R001" }

type deadEndpointRef struct {
	ep       model.ProxyEndpoint
	status   model.DialStatus
	envKey   string
	gitEntry *model.GitProxyEntry
	isTool   bool
	isSys    bool
}

func effectiveDialStatus(ep model.ProxyEndpoint) model.DialStatus {
	if ep.DialStatus != "" {
		return ep.DialStatus
	}
	if ep.Reachable == nil {
		return model.DialStatusUnknown
	}
	if *ep.Reachable {
		return model.DialStatusListening
	}
	low := strings.ToLower(ep.DialError)
	if strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded") {
		return model.DialStatusTimeout
	}
	return model.DialStatusRefused
}

func (DeadPortRule) Evaluate(snap model.Snapshot) []model.Finding {
	tunActive := snap.TUNRoute != nil && snap.TUNRoute.Active
	isWSL2 := snap.TUNRoute != nil && snap.TUNRoute.IsWSL2

	grouped := make(map[string][]deadEndpointRef)
	var keys []string

	addRef := func(ref deadEndpointRef) {
		if !ref.ep.IsLoopback() {
			return
		}
		st := effectiveDialStatus(ref.ep)
		if st == model.DialStatusUnknown || st == model.DialStatusListening {
			return
		}
		// Avoid duplicate CONFLICT noise when R002 (TUN+env), R004 (Git), R006 (WSL2),
		// or R007 (Toolchains) already owns the refused port with more specific remediation.
		if st == model.DialStatusRefused {
			if ref.envKey != "" && (tunActive || isWSL2) {
				return
			}
			if ref.gitEntry != nil || ref.isTool {
				return
			}
		}

		addr := ref.ep.Addr()
		if addr == "" {
			return
		}
		ref.status = st
		groupKey := string(st) + "|" + addr
		if _, exists := grouped[groupKey]; !exists {
			keys = append(keys, groupKey)
		}
		grouped[groupKey] = append(grouped[groupKey], ref)
	}

	if snap.ShellEnv != nil {
		for _, v := range snap.ShellEnv.Vars {
			if v.Endpoint != nil {
				addRef(deadEndpointRef{ep: *v.Endpoint, envKey: v.Key})
			}
		}
	}
	if snap.GitConfig != nil {
		for i := range snap.GitConfig.Entries {
			e := &snap.GitConfig.Entries[i]
			addRef(deadEndpointRef{ep: e.Endpoint, gitEntry: e})
		}
	}
	if snap.SystemProxy != nil {
		for _, ep := range snap.SystemProxy.Endpoints {
			addRef(deadEndpointRef{ep: ep, isSys: true})
		}
	}
	if snap.ToolConfig != nil {
		for _, entry := range snap.ToolConfig.Entries {
			addRef(deadEndpointRef{ep: entry.Endpoint, isTool: true})
		}
	}

	if len(keys) == 0 {
		return nil
	}
	sort.Strings(keys)

	findings := make([]model.Finding, 0, len(keys))
	for _, gk := range keys {
		refs := grouped[gk]
		st := refs[0].status
		addr := refs[0].ep.Addr()

		var evidence []string
		var envKeys []string
		var rcHints []string
		seenRC := make(map[string]bool)
		var gitCmds []string
		hasSys := false

		for _, r := range refs {
			dialErr := r.ep.DialError
			if dialErr == "" {
				dialErr = string(st)
			}
			originNote := ""
			if r.ep.Origin != "" && r.ep.Origin != "macOS scutil" && r.ep.Origin != "Linux gsettings" {
				originNote = fmt.Sprintf(" (%s)", r.ep.Origin)
			}
			evidence = append(evidence, fmt.Sprintf("%s=%s%s -> tcp dial %s: %s", r.ep.Source, r.ep.DisplayURL(), originNote, st, dialErr))

			if r.envKey != "" {
				envKeys = append(envKeys, r.envKey)
				if r.ep.Origin != "" && !seenRC[r.ep.Origin] {
					seenRC[r.ep.Origin] = true
					rcHints = append(rcHints, fmt.Sprintf("# Remove or update %s", r.ep.Origin))
				}
			}
			if r.gitEntry != nil {
				gitCmds = append(gitCmds, gitUnsetCommand(*r.gitEntry))
			}
			if r.isSys {
				hasSys = true
			}
		}

		switch st {
		case model.DialStatusTimeout:
			findings = append(findings, model.Finding{
				RuleID:    "R001",
				Severity:  model.SeverityWarn,
				Title:     "Proxy Port Timeout",
				RootCause: fmt.Sprintf("Local TCP probe to %s timed out; the proxy may be starting up, overloaded, or blocked by a local firewall.", addr),
				Evidence:  evidence,
				FixCommands: []string{
					"proxydoc --timeout 1s  # Retry with a longer local dial timeout",
				},
			})
		case model.DialStatusError:
			findings = append(findings, model.Finding{
				RuleID:    "R001",
				Severity:  model.SeverityWarn,
				Title:     "Proxy Port Unreachable",
				RootCause: fmt.Sprintf("Local TCP probe to %s failed with an unexpected error.", addr),
				Evidence:  evidence,
			})
		default:
			var fixes []string
			if len(envKeys) > 0 {
				fixes = append(fixes, "unset "+strings.Join(envKeys, " "))
				fixes = append(fixes, rcHints...)
			}
			fixes = append(fixes, gitCmds...)
			if hasSys {
				fixes = append(fixes, "# Start your proxy client or disable System Proxy in OS network settings")
			}
			findings = append(findings, model.Finding{
				RuleID:      "R001",
				Severity:    model.SeverityConflict,
				Title:       "Dead Proxy Port",
				RootCause:   fmt.Sprintf("Configured loopback proxy %s refused TCP connection, causing requests to fail immediately.", addr),
				Evidence:    evidence,
				FixCommands: fixes,
			})
		}
	}

	return findings
}
