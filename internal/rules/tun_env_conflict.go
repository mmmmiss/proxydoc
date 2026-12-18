package rules

import (
	"fmt"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// TUNEnvConflictRule (R002) detects active TUN proxy routing combined with explicit shell proxy env vars.
type TUNEnvConflictRule struct{}

func (TUNEnvConflictRule) ID() string { return "R002" }

func (TUNEnvConflictRule) Evaluate(snap model.Snapshot) []model.Finding {
	if snap.TUNRoute == nil || !snap.TUNRoute.Active {
		return nil
	}
	if snap.ShellEnv == nil || len(snap.ShellEnv.Endpoints) == 0 {
		return nil
	}

	var evidence []string
	var refusedKeys []string
	var refusedAddrs []string
	var refusedRCHints []string
	seenRefusedAddr := make(map[string]bool)
	seenRefusedRC := make(map[string]bool)

	for _, v := range snap.ShellEnv.Vars {
		if v.Endpoint == nil {
			continue
		}
		st := effectiveDialStatus(*v.Endpoint)
		status := "not probed"
		switch st {
		case model.DialStatusListening:
			status = "listening"
		case model.DialStatusRefused:
			status = "port closed"
			refusedKeys = append(refusedKeys, v.Key)
			if addr := v.Endpoint.Addr(); addr != "" && !seenRefusedAddr[addr] {
				seenRefusedAddr[addr] = true
				refusedAddrs = append(refusedAddrs, addr)
			}
			if v.Origin != "" && !seenRefusedRC[v.Origin] {
				seenRefusedRC[v.Origin] = true
				refusedRCHints = append(refusedRCHints, "# Edit "+v.Origin)
			}
		case model.DialStatusTimeout:
			status = "timed out"
		case model.DialStatusError:
			status = "dial error"
		}

		ev := fmt.Sprintf("env:%s=%s (%s)", v.Key, v.Endpoint.DisplayURL(), status)
		if v.Origin != "" {
			ev += " <- " + v.Origin
		}
		evidence = append(evidence, ev)
	}

	tunDesc := "active TUN interface"
	if len(snap.TUNRoute.Interfaces) > 0 {
		tunDesc = snap.TUNRoute.Interfaces[0].Name
	} else if snap.TUNRoute.DefaultInterface != "" {
		tunDesc = snap.TUNRoute.DefaultInterface
	}
	if snap.TUNRoute.FakeIPDetected {
		evidence = append([]string{fmt.Sprintf("tun:%s active with Fake-IP (%s)", tunDesc, snap.TUNRoute.FakeIPCIDR)}, evidence...)
	} else {
		evidence = append([]string{fmt.Sprintf("tun:%s active", tunDesc)}, evidence...)
	}

	if len(refusedKeys) > 0 {
		fixes := []string{"unset " + strings.Join(refusedKeys, " ")}
		fixes = append(fixes, refusedRCHints...)
		return []model.Finding{{
			RuleID:      "R002",
			Severity:    model.SeverityConflict,
			Title:       "TUN + Stale Env Proxy Conflict",
			RootCause:   fmt.Sprintf("Active TUN mode (%s) is routing traffic, while %s point(s) to a refused proxy port (%s).", tunDesc, strings.Join(refusedKeys, ", "), strings.Join(refusedAddrs, ", ")),
			Evidence:    evidence,
			FixCommands: fixes,
		}}
	}

	return []model.Finding{{
		RuleID:    "R002",
		Severity:  model.SeverityWarn,
		Title:     "TUN + Explicit Env Dual-Path Coexistence",
		RootCause: fmt.Sprintf("Active TUN mode (%s) and explicit Shell Env proxy variables coexist (potential dual-path configuration, not a confirmed split-brain failure: system/browser traffic may follow TUN while CLI tools follow explicit proxy env vars).", tunDesc),
		Evidence:  evidence,
	}}
}
