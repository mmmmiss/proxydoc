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

func TestEvaluate_R002AllCases(t *testing.T) {
	tunActive := &model.TUNRouteData{
		Active:         true,
		FakeIPDetected: true,
		FakeIPCIDR:     "198.18.0.0/15",
		Interfaces:     []model.TUNInterface{{Name: "utun4", IPv4: "198.18.0.1", Up: true}},
	}

	makeEP := func(key, raw string, st model.DialStatus, origin string) model.EnvVarEntry {
		ep := model.ParseProxyEndpoint(raw, "env:"+key, origin)
		ep.DialStatus = st
		switch st {
		case model.DialStatusListening:
			ep.Reachable = boolPtr(true)
		case model.DialStatusRefused, model.DialStatusTimeout, model.DialStatusError:
			ep.Reachable = boolPtr(false)
		}
		return model.EnvVarEntry{Key: key, Value: ep.Raw, Endpoint: &ep, Origin: origin}
	}

	t.Run("one refused and one listening only unsets refused", func(t *testing.T) {
		vRefused := makeEP("ALL_PROXY", "http://127.0.0.1:1087", model.DialStatusRefused, "~/.zshrc:10")
		vHealthy := makeEP("HTTP_PROXY", "http://127.0.0.1:7890", model.DialStatusListening, "~/.zshrc:11")
		snap := model.Snapshot{
			TUNRoute: tunActive,
			ShellEnv: &model.ShellEnvData{
				Endpoints: []model.ProxyEndpoint{*vRefused.Endpoint, *vHealthy.Endpoint},
				Vars:      []model.EnvVarEntry{vRefused, vHealthy},
				NoProxyUC: "localhost,127.0.0.1,::1",
			},
		}
		findings, summary := Evaluate(snap, DefaultRules())
		if summary.ConflictCount != 1 {
			t.Fatalf("expected 1 conflict, got %+v (%+v)", summary, findings)
		}
		r002 := findings[0]
		if r002.RuleID != "R002" || r002.Severity != model.SeverityConflict {
			t.Fatalf("unexpected R002: %+v", r002)
		}
		fixes := strings.Join(r002.FixCommands, "\n")
		if !strings.Contains(fixes, "unset ALL_PROXY") || strings.Contains(fixes, "HTTP_PROXY") {
			t.Fatalf("R002 fix must only unset refused ALL_PROXY and never delete healthy HTTP_PROXY, got: %v", r002.FixCommands)
		}
		if !strings.Contains(fixes, "~/.zshrc:10") || strings.Contains(fixes, "~/.zshrc:11") {
			t.Fatalf("R002 rc hint must only reference refused origin, got: %v", r002.FixCommands)
		}
	})

	t.Run("all listening emits WARN dual-path coexistence without unset", func(t *testing.T) {
		vHTTP := makeEP("HTTP_PROXY", "http://127.0.0.1:7890", model.DialStatusListening, "")
		vSOCKS := makeEP("ALL_PROXY", "socks5://127.0.0.1:7891", model.DialStatusListening, "")
		snap := model.Snapshot{
			TUNRoute: tunActive,
			ShellEnv: &model.ShellEnvData{
				Endpoints: []model.ProxyEndpoint{*vHTTP.Endpoint, *vSOCKS.Endpoint},
				Vars:      []model.EnvVarEntry{vHTTP, vSOCKS},
				NoProxyUC: "localhost,127.0.0.1,::1",
			},
		}
		findings, summary := Evaluate(snap, DefaultRules())
		if summary.ConflictCount != 0 || summary.WarnCount != 1 {
			t.Fatalf("expected 0 conflicts and 1 WARN, got %+v (%+v)", summary, findings)
		}
		r002 := findings[0]
		if r002.Title != "TUN + Explicit Env Dual-Path Coexistence" || len(r002.FixCommands) != 0 {
			t.Fatalf("healthy TUN + env must emit dual-path WARN with no unset FixCommands, got: %+v", r002)
		}
	})

	t.Run("all refused unsets all refused", func(t *testing.T) {
		v1 := makeEP("http_proxy", "http://127.0.0.1:1087", model.DialStatusRefused, "")
		v2 := makeEP("https_proxy", "http://127.0.0.1:1087", model.DialStatusRefused, "")
		snap := model.Snapshot{
			TUNRoute: tunActive,
			ShellEnv: &model.ShellEnvData{
				Endpoints: []model.ProxyEndpoint{*v1.Endpoint, *v2.Endpoint},
				Vars:      []model.EnvVarEntry{v1, v2},
				NoProxyUC: "localhost,127.0.0.1,::1",
			},
		}
		findings, _ := Evaluate(snap, DefaultRules())
		if len(findings) != 1 || findings[0].FixCommands[0] != "unset http_proxy https_proxy" {
			t.Fatalf("expected unset http_proxy https_proxy, got: %+v", findings)
		}
	})

	t.Run("TUN active with no env proxy yields clean", func(t *testing.T) {
		snap := model.Snapshot{
			TUNRoute: tunActive,
			ShellEnv: &model.ShellEnvData{},
		}
		findings, _ := Evaluate(snap, DefaultRules())
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings, got: %+v", findings)
		}
	})

	t.Run("TUN active with timeout error and unprobed never treated as refused", func(t *testing.T) {
		vTimeout := makeEP("http_proxy", "http://127.0.0.1:7890", model.DialStatusTimeout, "")
		vErr := makeEP("https_proxy", "http://127.0.0.1:7891", model.DialStatusError, "")
		vRemote := makeEP("ALL_PROXY", "http://proxy.corp.internal:3128", model.DialStatusUnknown, "")
		snap := model.Snapshot{
			TUNRoute: tunActive,
			ShellEnv: &model.ShellEnvData{
				Endpoints: []model.ProxyEndpoint{*vTimeout.Endpoint, *vErr.Endpoint, *vRemote.Endpoint},
				Vars:      []model.EnvVarEntry{vTimeout, vErr, vRemote},
				NoProxyUC: "localhost,127.0.0.1,::1",
			},
		}
		findings, summary := Evaluate(snap, DefaultRules())
		if summary.ConflictCount != 0 {
			t.Fatalf("timeout/error/unprobed must NEVER cause CONFLICT, got: %+v", findings)
		}
		var r002 model.Finding
		for _, f := range findings {
			if f.RuleID == "R002" {
				r002 = f
			}
		}
		if r002.RuleID != "R002" || r002.Severity != model.SeverityWarn || len(r002.FixCommands) != 0 {
			t.Fatalf("expected R002 WARN with no unset FixCommands, got: %+v", r002)
		}
		ev := strings.Join(r002.Evidence, "\n")
		if !strings.Contains(ev, "(timed out)") || !strings.Contains(ev, "(dial error)") || !strings.Contains(ev, "(not probed)") {
			t.Fatalf("evidence did not distinguish timeout/error/not probed: %s", ev)
		}
	})
}

func TestEvaluate_R005IndependentCaseAnalysis(t *testing.T) {
	epAlive := model.ParseProxyEndpoint("http://127.0.0.1:7890", "env:http_proxy", "")
	epAlive.Reachable = boolPtr(true)
	epAlive.DialStatus = model.DialStatusListening

	runR005 := func(uc, lc string) []model.Finding {
		var vars []model.EnvVarEntry
		vars = append(vars, model.EnvVarEntry{Key: "http_proxy", Value: epAlive.Raw, Endpoint: &epAlive})
		if lc != "" {
			vars = append(vars, model.EnvVarEntry{Key: "no_proxy", Value: lc})
		}
		if uc != "" {
			vars = append(vars, model.EnvVarEntry{Key: "NO_PROXY", Value: uc})
		}
		snap := model.Snapshot{
			ShellEnv: &model.ShellEnvData{
				Endpoints: []model.ProxyEndpoint{epAlive},
				Vars:      vars,
				NoProxyUC: uc,
				NoProxyLC: lc,
			},
		}
		return NoProxyLeakRule{}.Evaluate(snap)
	}

	t.Run("uppercase only missing ::1", func(t *testing.T) {
		f := runR005("localhost,127.0.0.1", "")
		if len(f) != 1 || len(f[0].FixCommands) != 1 || f[0].FixCommands[0] != `export NO_PROXY='localhost,127.0.0.1,::1'` {
			t.Fatalf("unexpected fix: %+v", f)
		}
	})

	t.Run("lowercase only missing ::1", func(t *testing.T) {
		f := runR005("", "localhost,127.0.0.1")
		if len(f) != 1 || len(f[0].FixCommands) != 1 || f[0].FixCommands[0] != `export no_proxy='localhost,127.0.0.1,::1'` {
			t.Fatalf("unexpected fix: %+v", f)
		}
	})

	t.Run("both set with different unique entries preserved", func(t *testing.T) {
		f := runR005("corp.internal,127.0.0.1", "dev.local,localhost")
		if len(f) != 1 || len(f[0].FixCommands) != 2 {
			t.Fatalf("expected 2 independent fixes, got: %+v", f)
		}
		if f[0].FixCommands[0] != `export NO_PROXY='corp.internal,127.0.0.1,localhost,::1'` {
			t.Errorf("uppercase fix corrupted or dropped unique entry: %q", f[0].FixCommands[0])
		}
		if f[0].FixCommands[1] != `export no_proxy='dev.local,localhost,127.0.0.1,::1'` {
			t.Errorf("lowercase fix corrupted or dropped unique entry: %q", f[0].FixCommands[1])
		}
	})

	t.Run("split across cases must NOT be merged to pass", func(t *testing.T) {
		// NO_PROXY has localhost,127.0.0.1 and no_proxy has ::1 — neither alone is complete!
		f := runR005("localhost,127.0.0.1", "::1")
		if len(f) != 1 {
			t.Fatalf("expected R005 advisory when loopback entries are split across NO_PROXY and no_proxy, got: %+v", f)
		}
		if len(f[0].FixCommands) != 2 {
			t.Fatalf("expected fixes for both incomplete variables, got: %v", f[0].FixCommands)
		}
	})

	t.Run("127.0.0.0/8 satisfies 127.0.0.1", func(t *testing.T) {
		if f := runR005("localhost,127.0.0.0/8,::1", ""); len(f) != 0 {
			t.Fatalf("expected 127.0.0.0/8 to pass, got: %+v", f)
		}
	})

	t.Run("IPv6 ::1 and [::1] satisfy ::1", func(t *testing.T) {
		if f := runR005("localhost,127.0.0.1,[::1]", ""); len(f) != 0 {
			t.Fatalf("expected [::1] to pass, got: %+v", f)
		}
	})

	t.Run("wildcard * satisfies all", func(t *testing.T) {
		if f := runR005("*", ""); len(f) != 0 {
			t.Fatalf("expected * to pass, got: %+v", f)
		}
	})

	t.Run("both unset and wording distinguishes omission from confirmed leak", func(t *testing.T) {
		f := runR005("", "")
		if len(f) != 1 || f[0].Severity != model.SeverityWarn {
			t.Fatalf("expected WARN, got: %+v", f)
		}
		if !strings.Contains(f[0].RootCause, "not proof of an active leak") || !strings.Contains(f[0].RootCause, "Clients differ") {
			t.Fatalf("RootCause wording should note configuration omission and client differences: %q", f[0].RootCause)
		}
		if len(f[0].FixCommands) != 2 || f[0].FixCommands[0] != `export NO_PROXY='localhost,127.0.0.1,::1'` || f[0].FixCommands[1] != `export no_proxy='localhost,127.0.0.1,::1'` {
			t.Fatalf("both-unset should cover both NO_PROXY and no_proxy safely: %v", f[0].FixCommands)
		}
	})
}

func TestEvaluate_CaseShadowingOrderAndSmartFix(t *testing.T) {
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
				{Key: "NO_PROXY", Value: "localhost, 127.0.0.1, ::1"},
			},
			NoProxyLC: "127.0.0.1, localhost, ::1",
			NoProxyUC: "localhost, 127.0.0.1, ::1",
		},
	}

	findings, _ := Evaluate(snap, DefaultRules())
	var r003 []model.Finding
	for _, f := range findings {
		if f.RuleID == "R003" {
			r003 = append(r003, f)
		}
	}
	if len(r003) != 1 {
		t.Fatalf("expected exactly 1 R003, got: %+v", r003)
	}
	if len(r003[0].FixCommands) == 0 || !strings.HasPrefix(r003[0].FixCommands[0], "unset http_proxy") {
		t.Fatalf("expected smart fix to unset dead http_proxy, got: %v", r003[0].FixCommands)
	}
}

func TestEvaluate_GitOverridesDisabledAndWorktree(t *testing.T) {
	epSys := model.ParseProxyEndpoint("http://127.0.0.1:7890", "sysproxy:http", "macOS scutil")
	epSys.Reachable = boolPtr(true)
	epSys.DialStatus = model.DialStatusListening

	epGitDead := model.ParseProxyEndpoint("http://127.0.0.1:1087", "git:http.proxy", "/Users/alice/.gitconfig")
	epGitDead.Reachable = boolPtr(false)
	epGitDead.DialStatus = model.DialStatusRefused

	// Earlier dead http.proxy disabled by later empty override -> no R004 conflict!
	snap := model.Snapshot{
		SystemProxy: &model.SystemProxyData{Enabled: true, Endpoints: []model.ProxyEndpoint{epSys}},
		GitConfig: &model.GitConfigData{
			Entries: []model.GitProxyEntry{
				{Key: "http.proxy", Scope: "global", FilePath: "/Users/alice/.gitconfig", Endpoint: epGitDead},
				{Key: "http.proxy", Scope: "local", FilePath: "/Users/alice/repo/.git/config", Disabled: true},
			},
		},
	}
	if findings, _ := Evaluate(snap, DefaultRules()); len(findings) != 0 {
		t.Fatalf("expected empty override to disable earlier dead http.proxy, got: %+v", findings)
	}

	// Worktree dead proxy -> uses --worktree
	snap = model.Snapshot{
		GitConfig: &model.GitConfigData{
			Entries: []model.GitProxyEntry{
				{Key: "http.proxy", Scope: "worktree", FilePath: "/Users/alice/repo/.git/worktrees/wt1/config.worktree", Endpoint: epGitDead},
			},
		},
	}
	findings, _ := Evaluate(snap, DefaultRules())
	if len(findings) != 1 || findings[0].FixCommands[0] != "git config --worktree --unset http.proxy" {
		t.Fatalf("expected --worktree unset command, got: %+v", findings)
	}
}

func TestEvaluate_R006WSLLoopbackIsolated(t *testing.T) {
	epRefused := model.ParseProxyEndpoint("http://127.0.0.1:7890", "env:http_proxy", "~/.bashrc:15")
	epRefused.Reachable = boolPtr(false)
	epRefused.DialStatus = model.DialStatusRefused

	// Inside WSL2 with refused loopback env proxy -> triggers R006 (and does NOT duplicate R001)
	snap := model.Snapshot{
		TUNRoute: &model.TUNRouteData{Active: false, IsWSL2: true, DefaultInterface: "eth0"},
		ShellEnv: &model.ShellEnvData{
			Endpoints: []model.ProxyEndpoint{epRefused},
			Vars:      []model.EnvVarEntry{{Key: "http_proxy", Value: epRefused.Raw, Endpoint: &epRefused, Origin: "~/.bashrc:15"}},
			NoProxyUC: "localhost,127.0.0.1,::1",
		},
	}
	findings, summary := Evaluate(snap, DefaultRules())
	if summary.ConflictCount != 1 || findings[0].RuleID != "R006" {
		t.Fatalf("expected single R006 conflict inside WSL2, got summary=%+v findings=%+v", summary, findings)
	}
	if !strings.Contains(findings[0].FixCommands[0], "networkingMode=mirrored") {
		t.Fatalf("expected mirrored mode guidance in R006, got: %v", findings[0].FixCommands)
	}

	// Inside WSL2 with listening loopback proxy (mirrored mode working) -> no R006
	epAlive := epRefused
	epAlive.Reachable = boolPtr(true)
	epAlive.DialStatus = model.DialStatusListening
	snap.ShellEnv.Endpoints = []model.ProxyEndpoint{epAlive}
	snap.ShellEnv.Vars[0].Endpoint = &epAlive
	if findings, _ := Evaluate(snap, DefaultRules()); len(findings) != 0 {
		t.Fatalf("expected 0 findings when WSL2 loopback proxy is listening, got: %+v", findings)
	}
}

func TestToolOverrideRule_R007(t *testing.T) {
	epRefused := model.ParseProxyEndpoint("http://127.0.0.1:7890", "tool:npm:proxy", "~/.npmrc:2")
	epRefused.Reachable = boolPtr(false)
	epRefused.DialStatus = model.DialStatusRefused

	epAlive := model.ParseProxyEndpoint("http://127.0.0.1:7890", "tool:docker:default.httpProxy", "~/.docker/config.json")
	epAlive.Reachable = boolPtr(true)
	epAlive.DialStatus = model.DialStatusListening

	epOther := model.ParseProxyEndpoint("http://127.0.0.1:1087", "tool:pip:proxy", "~/.config/pip/pip.conf:2")
	epOther.Reachable = boolPtr(true)
	epOther.DialStatus = model.DialStatusListening

	epTimeout := model.ParseProxyEndpoint("http://127.0.0.1:9000", "tool:npm:https-proxy", "~/.npmrc:3")
	epTimeout.Reachable = boolPtr(false)
	epTimeout.DialStatus = model.DialStatusTimeout

	// 1. Refused port -> R007 CONFLICT with tool-specific fix command (no duplicate R001)
	snap := model.Snapshot{
		ToolConfig: &model.ToolConfigData{
			Entries: []model.ToolProxyEntry{
				{Tool: "npm", Key: "proxy", Origin: "~/.npmrc:2", Endpoint: epRefused},
				{Tool: "docker", Key: "proxies.default.httpProxy", Origin: "~/.docker/config.json", Endpoint: epRefused},
				{Tool: "pip", Key: "PIP_PROXY", Origin: "env:PIP_PROXY", Endpoint: epRefused},
			},
		},
	}
	findings, summary := Evaluate(snap, DefaultRules())
	if summary.ConflictCount != 3 {
		t.Fatalf("expected 3 R007 conflicts, got %+v", findings)
	}
	for _, f := range findings {
		if f.RuleID != "R007" {
			t.Errorf("expected R007 without duplicate R001, got %s", f.RuleID)
		}
	}

	// 2. System proxy enabled & mismatch -> R007 WARN; matching -> no finding
	sysEp := model.ParseProxyEndpoint("http://127.0.0.1:7890", "sysproxy:http", "macOS scutil")
	snapMismatch := model.Snapshot{
		SystemProxy: &model.SystemProxyData{Enabled: true, Endpoints: []model.ProxyEndpoint{sysEp}},
		ToolConfig: &model.ToolConfigData{
			Entries: []model.ToolProxyEntry{
				{Tool: "docker", Key: "proxies.default.httpProxy", Origin: "~/.docker/config.json", Endpoint: epAlive},
				{Tool: "pip", Key: "proxy", Origin: "~/.config/pip/pip.conf:2", Endpoint: epOther},
			},
		},
	}
	findings, summary = Evaluate(snapMismatch, DefaultRules())
	if len(findings) != 1 || findings[0].RuleID != "R007" || findings[0].Severity != model.SeverityWarn {
		t.Fatalf("expected 1 R007 WARN for mismatch, got %+v", findings)
	}

	// 3. TUN active + healthy toolchain proxy -> R007 WARN
	snapTUN := model.Snapshot{
		TUNRoute: &model.TUNRouteData{Active: true},
		ToolConfig: &model.ToolConfigData{
			Entries: []model.ToolProxyEntry{
				{Tool: "docker", Key: "proxies.default.httpProxy", Origin: "~/.docker/config.json", Endpoint: epAlive},
			},
		},
	}
	findings, _ = Evaluate(snapTUN, DefaultRules())
	if len(findings) != 1 || findings[0].RuleID != "R007" || findings[0].Severity != model.SeverityWarn {
		t.Fatalf("expected 1 R007 WARN under TUN, got %+v", findings)
	}

	// 4. Timeout -> R001 WARN (not R007 CONFLICT)
	snapTO := model.Snapshot{
		ToolConfig: &model.ToolConfigData{
			Entries: []model.ToolProxyEntry{
				{Tool: "npm", Key: "https-proxy", Origin: "~/.npmrc:3", Endpoint: epTimeout},
			},
		},
	}
	findings, summary = Evaluate(snapTO, DefaultRules())
	if summary.ConflictCount != 0 || len(findings) != 1 || findings[0].RuleID != "R001" || findings[0].Severity != model.SeverityWarn {
		t.Fatalf("expected 1 R001 WARN on timeout, got %+v", findings)
	}
}
