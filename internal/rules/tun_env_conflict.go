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

	var envKeys []string
	var evidence []string
	var rcHints []string
	seenRC := make(map[string]bool)
	anyRefused := false
	deadAddr := ""

	for _, v := range snap.ShellEnv.Vars {
		if v.Endpoint == nil {
			continue
		}
		envKeys = append(envKeys, v.Key)
		st := effectiveDialStatus(*v.Endpoint)
		status := "not probed"
		switch st {
		case model.DialStatusListening:
			status = "listening"
		case model.DialStatusRefused:
			anyRefused = true
			deadAddr = v.Endpoint.Addr()
			status = "port closed"
		case model.DialStatusTimeout:
			status = "timed out"
		case model.DialStatusError:
			status = "dial error"
		}

		ev := fmt.Sprintf("env:%s=%s (%s)", v.Key, v.Endpoint.DisplayURL(), status)
		if v.Origin != "" {
			ev += " <- " + v.Origin
			if !seenRC[v.Origin] {
				seenRC[v.Origin] = true
				rcHints = append(rcHints, "# Edit "+v.Origin)
			}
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

	if anyRefused {
		fixes := []string{"unset " + strings.Join(envKeys, " ")}
		fixes = append(fixes, rcHints...)
		return []model.Finding{{
			RuleID:      "R002",
			Severity:    model.SeverityConflict,
			Title:       "TUN + Stale Env Split-Brain",
			RootCause:   fmt.Sprintf("Active TUN mode (%s) is routing traffic, but Shell Env forces CLI tools into a closed proxy port (%s).", tunDesc, deadAddr),
			Evidence:    evidence,
			FixCommands: fixes,
		}}
	}

	fixes := []string{"# If using pure TUN mode without mixed HTTP/SOCKS port: unset " + strings.Join(envKeys, " ")}
	fixes = append(fixes, rcHints...)
	return []model.Finding{{
		RuleID:      "R002",
		Severity:    model.SeverityWarn,
		Title:       "TUN + Env Dual-Path Split-Brain",
		RootCause:   fmt.Sprintf("Active TUN mode (%s) and explicit Shell Env proxy are both set; if your proxy client disabled its local HTTP/SOCKS listener or uses Fake-IP DNS, CLI tools and browsers may take different paths.", tunDesc),
		Evidence:    evidence,
		FixCommands: fixes,
	}}
}
