package rules

import (
	"strings"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
)

func boolPtr(b bool) *bool { return &b }

func TestEvaluate_CleanState(t *testing.T) {
	snap := model.Snapshot{
		SystemProxy: &model.SystemProxyData{Enabled: false},
		TUNRoute:    &model.TUNRouteData{Active: true, FakeIPDetected: true, FakeIPCIDR: "198.18.0.0/15"},
		ShellEnv:    &model.ShellEnvData{},
		GitConfig:   &model.GitConfigData{},
	}

	findings, summary := Evaluate(snap, DefaultRules())
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on clean TUN state, got %d: %+v", len(findings), findings)
	}
	if summary.Status != model.SeverityOK || summary.ConflictCount != 0 || summary.WarnCount != 0 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestEvaluate_MultiConflictSplitBrainNoDuplicateR001(t *testing.T) {
	epDead7890 := model.ParseProxyEndpoint("http://127.0.0.1:7890", "env:ALL_PROXY", "~/.zshrc:42")
	epDead7890.Reachable = boolPtr(false)
	epDead7890.DialStatus = model.DialStatusRefused
	epDead7890.DialError = "connection refused"

	epGitDead := model.ParseProxyEndpoint("http://127.0.0.1:1087", "git:http.proxy", "/Users/alice/.gitconfig")
	epGitDead.Reachable = boolPtr(false)
	epGitDead.DialStatus = model.DialStatusRefused
	epGitDead.DialError = "connection refused"

	snap := model.Snapshot{
		SystemProxy: &model.SystemProxyData{Enabled: false},
		TUNRoute: &model.TUNRouteData{
			Active:         true,
			FakeIPDetected: true,
			FakeIPCIDR:     "198.18.0.0/15",
			Interfaces:     []model.TUNInterface{{Name: "utun4", IPv4: "198.18.0.1", Up: true}},
		},
		ShellEnv: &model.ShellEnvData{
			Endpoints: []model.ProxyEndpoint{epDead7890},
			Vars: []model.EnvVarEntry{
				{Key: "ALL_PROXY", Value: "http://127.0.0.1:7890", Endpoint: &epDead7890, Origin: "~/.zshrc:42"},
			},
		},
		GitConfig: &model.GitConfigData{
			Endpoints: []model.ProxyEndpoint{epGitDead},
			Entries: []model.GitProxyEntry{
				{Key: "http.proxy", Scope: "global", FilePath: "/Users/alice/.gitconfig", Endpoint: epGitDead},
			},
		},
	}

	findings, summary := Evaluate(snap, DefaultRules())
	if summary.Status != model.SeverityConflict {
		t.Fatalf("Status = %q, want CONFLICT", summary.Status)
	}
	// Expect R002 (CONFLICT), R004 (CONFLICT), R005 (WARN) without duplicate R001 for env/git
	if summary.ConflictCount != 2 || summary.WarnCount != 1 {
		t.Fatalf("unexpected counts: %+v (findings: %+v)", summary, findings)
	}
	sawWarn := false
	for _, f := range findings {
		if f.Severity == model.SeverityWarn {
			sawWarn = true
		} else if sawWarn && f.Severity == model.SeverityConflict {
			t.Fatalf("expected all CONFLICTs sorted before WARNs")
		}
	}
}

func TestEvaluate_DialTimeoutIsWarnNotConflict(t *testing.T) {
	epTimeout := model.ParseProxyEndpoint("http://127.0.0.1:7890", "env:http_proxy", "")
	epTimeout.Reachable = boolPtr(false)
	epTimeout.DialStatus = model.DialStatusTimeout
	epTimeout.DialError = "context deadline exceeded"

	snap := model.Snapshot{
		ShellEnv: &model.ShellEnvData{
			Endpoints: []model.ProxyEndpoint{epTimeout},
			Vars:      []model.EnvVarEntry{{Key: "http_proxy", Value: epTimeout.Raw, Endpoint: &epTimeout}},
			NoProxy:   "localhost,127.0.0.1,::1",
			NoProxyUC: "localhost,127.0.0.1,::1",
		},
	}

	findings, summary := Evaluate(snap, DefaultRules())
	if summary.ConflictCount != 0 || summary.WarnCount != 1 {
		t.Fatalf("expected 0 conflicts and 1 timeout WARN, got summary=%+v findings=%+v", summary, findings)
	}
	if findings[0].RuleID != "R001" || findings[0].Title != "Proxy Port Timeout" {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
}

func TestEvaluate_RemoteProxyNeverLabeledListening(t *testing.T) {
	epRemote := model.ParseProxyEndpoint("http://proxy.corp.internal:3128", "env:https_proxy", "")
	// Reachable is nil (remote host not dialed)
	snap := model.Snapshot{
		TUNRoute: &model.TUNRouteData{Active: true, DefaultInterface: "utun4", DefaultViaTUN: true},
		ShellEnv: &model.ShellEnvData{
			Endpoints: []model.ProxyEndpoint{epRemote},
			Vars:      []model.EnvVarEntry{{Key: "https_proxy", Value: epRemote.Raw, Endpoint: &epRemote}},
			NoProxy:   "localhost,127.0.0.1,::1",
			NoProxyUC: "localhost,127.0.0.1,::1",
		},
	}

	findings, _ := Evaluate(snap, DefaultRules())
	if len(findings) != 1 || findings[0].RuleID != "R002" {
		t.Fatalf("expected R002 warn, got: %+v", findings)
	}
	joined := strings.Join(findings[0].Evidence, "\n")
	if strings.Contains(joined, "(listening)") || !strings.Contains(joined, "(not probed)") {
		t.Fatalf("remote proxy evidence fabricated listening status: %s", joined)
	}
}

func TestEvaluate_CaseShadowingOrderAndSmartFix(t *testing.T) {
	// Different order in no_proxy vs NO_PROXY must NOT trigger R003
	epAlive := model.ParseProxyEndpoint("http://127.0.0.1:7890", "env:HTTP_PROXY", "")
	epAlive.Reachable = boolPtr(true)
	epAlive.DialStatus = model.DialStatusListening

	epDead := model.ParseProxyEndpoint("http://127.0.0.1:1087", "env:http_proxy", "~/.zshrc:10")
	epDead.Reachable = boolPtr(false)
	epDead.DialStatus = model.DialStatusRefused

	snap := model.Snapshot{
		ShellEnv: &model.ShellEnvData{
			Endpoints: []model.ProxyEndpoint{epDead, epAlive},
			Vars: []model.EnvVarEntry{
				{Key: "http_proxy", Value: epDead.Raw, Endpoint: &epDead, Origin: "~/.zshrc:10"},
				{Key: "HTTP_PROXY", Value: epAlive.Raw, Endpoint: &epAlive},
				{Key: "no_proxy", Value: "127.0.0.1, localhost, ::1"},
				{Key: "NO_PROXY", Value: "localhost,127.0.0.1,[::1]"},
			},
			NoProxyLC: "127.0.0.1, localhost, ::1",
			NoProxyUC: "localhost,127.0.0.1,[::1]",
			NoProxy:   "localhost,127.0.0.1,[::1]",
		},
	}

	// Wait: [::1] vs ::1 in no_proxy is different unless normalized, let's test exact order equivalence:
	snap.ShellEnv.Vars[3].Value = "localhost, 127.0.0.1, ::1"
	snap.ShellEnv.NoProxyUC = "localhost, 127.0.0.1, ::1"

	findings, _ := Evaluate(snap, DefaultRules())
	var r003 []model.Finding
	for _, f := range findings {
		if f.RuleID == "R003" {
			r003 = append(r003, f)
		}
	}
	if len(r003) != 1 {
		t.Fatalf("expected exactly 1 R003 (URL pair only, not order-only no_proxy), got: %+v", r003)
	}
	if len(r003[0].FixCommands) == 0 || !strings.HasPrefix(r003[0].FixCommands[0], "unset http_proxy") {
		t.Fatalf("expected smart fix to unset dead http_proxy and keep listening HTTP_PROXY, got: %v", r003[0].FixCommands)
	}
}

func TestEvaluate_GitLocalhostEquivalenceAndIncludedFile(t *testing.T) {
	epSys := model.ParseProxyEndpoint("http://127.0.0.1:7890", "sysproxy:http", "macOS scutil")
	epSys.Reachable = boolPtr(true)
	epSys.DialStatus = model.DialStatusListening

	epGitMatch := model.ParseProxyEndpoint("http://localhost:7890", "git:http.proxy", "/Users/alice/.gitconfig")
	epGitMatch.Reachable = boolPtr(true)
	epGitMatch.DialStatus = model.DialStatusListening

	// localhost:7890 matches 127.0.0.1:7890 -> no R004 mismatch
	snap := model.Snapshot{
		SystemProxy: &model.SystemProxyData{Enabled: true, Endpoints: []model.ProxyEndpoint{epSys}},
		GitConfig: &model.GitConfigData{
			Endpoints: []model.ProxyEndpoint{epGitMatch},
			Entries:   []model.GitProxyEntry{{Key: "http.proxy", Scope: "global", FilePath: "/Users/alice/.gitconfig", Endpoint: epGitMatch}},
		},
	}
	findings, _ := Evaluate(snap, DefaultRules())
	if len(findings) != 0 {
		t.Fatalf("expected localhost:7890 to match 127.0.0.1:7890, got: %+v", findings)
	}

	// Included gitconfig dead port -> fix uses --file
	epGitDead := model.ParseProxyEndpoint("http://127.0.0.1:1087", "git:http.proxy", "/Users/alice/.gitconfig-work")
	epGitDead.Reachable = boolPtr(false)
	epGitDead.DialStatus = model.DialStatusRefused
	snap = model.Snapshot{
		GitConfig: &model.GitConfigData{
			Endpoints: []model.ProxyEndpoint{epGitDead},
			Entries: []model.GitProxyEntry{
				{Key: "http.proxy", Scope: "global", FilePath: "/Users/alice/.gitconfig-work", IsIncluded: true, Endpoint: epGitDead},
			},
		},
	}
	findings, _ = Evaluate(snap, DefaultRules())
	if len(findings) != 1 || !strings.Contains(findings[0].FixCommands[0], `git config --file "/Users/alice/.gitconfig-work" --unset http.proxy`) {
		t.Fatalf("expected --file unset command for included gitconfig, got: %+v", findings)
	}
}

func TestEvaluate_NoProxyCIDRWildcardAndLowercasePreservation(t *testing.T) {
	epAlive := model.ParseProxyEndpoint("http://127.0.0.1:7890", "env:http_proxy", "")
	epAlive.Reachable = boolPtr(true)
	epAlive.DialStatus = model.DialStatusListening

	// 127.0.0.0/8 satisfies 127.0.0.1
	snap := model.Snapshot{
		ShellEnv: &model.ShellEnvData{
			Endpoints: []model.ProxyEndpoint{epAlive},
			Vars:      []model.EnvVarEntry{{Key: "http_proxy", Value: epAlive.Raw, Endpoint: &epAlive}},
			NoProxyUC: "localhost,127.0.0.0/8,::1",
			NoProxy:   "localhost,127.0.0.0/8,::1",
		},
	}
	findings, _ := Evaluate(snap, DefaultRules())
	if len(findings) != 0 {
		t.Fatalf("expected 127.0.0.0/8 to satisfy R005, got: %+v", findings)
	}

	// Wildcard * satisfies R005
	snap.ShellEnv.NoProxyUC = "*"
	snap.ShellEnv.NoProxy = "*"
	findings, _ = Evaluate(snap, DefaultRules())
	if len(findings) != 0 {
		t.Fatalf("expected * to satisfy R005, got: %+v", findings)
	}

	// Lowercase-only no_proxy -> fix command must update lowercase no_proxy so it doesn't cause R003
	snap.ShellEnv.NoProxyUC = ""
	snap.ShellEnv.NoProxyLC = "localhost,127.0.0.1"
	snap.ShellEnv.NoProxy = "localhost,127.0.0.1"
	findings, _ = Evaluate(snap, DefaultRules())
	if len(findings) != 1 || findings[0].FixCommands[0] != `export no_proxy="localhost,127.0.0.1,::1"` {
		t.Fatalf("expected lowercase export no_proxy fix, got: %+v", findings)
	}
}
