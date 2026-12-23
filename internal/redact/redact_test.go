package redact

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
)

func TestRedactReport_ComprehensiveAndSyntheticSecrets(t *testing.T) {
	epCred := model.ParseProxyEndpoint("http://synth_user:synth_p4ssw0rd@127.0.0.1:7890", "env:ALL_PROXY", "/Users/alice/.zshrc:42")
	epCred.DialError = "dial tcp [fe80::1a2b:3c4d:5e6f:7788]:7890: connect: connection refused via proxy.corp.internal"
	epCorp := model.ParseProxyEndpoint("http://proxy.corp.internal:3128", "env:https_proxy", "/home/bob/.bashrc:10")
	epGit := model.ParseProxyEndpoint("http://203.0.113.9:8080", "git:http.https://github.com.proxy", `C:\Users\alice\.gitconfig`)

	orig := model.Report{
		Version: "0.1.0",
		OS:      "darwin",
		Arch:    "arm64",
		Snapshot: model.Snapshot{
			Probes: map[string]model.ProbeResult{
				"tunroute": {Name: "tunroute", Status: model.ProbeStatusOK, Detail: "utun4 active · Fake-IP 198.18.0.0/15"},
			},
			SystemProxy: &model.SystemProxyData{
				Enabled:        true,
				PACEnabled:     true,
				PACURL:         "https://pac_user:pac_secret@sub.corp.internal/sub/abcdef0123456789abcdef/proxy.pac?token=synth_token_999",
				ExceptionsList: []string{"127.0.0.1", "localhost", "10.24.1.5", "*.corp.internal", "github.com"},
			},
			TUNRoute: &model.TUNRouteData{
				Active:         true,
				FakeIPDetected: true,
				FakeIPCIDR:     "198.18.0.0/15",
				Interfaces:     []model.TUNInterface{{Name: "utun4", IPv4: "198.18.0.1", Up: true}},
			},
			ShellEnv: &model.ShellEnvData{
				Endpoints: []model.ProxyEndpoint{epCred, epCorp},
				NoProxy:   "localhost,127.0.0.1,10.24.1.5,gitlab.mycompany.local,github.com",
				Vars: []model.EnvVarEntry{
					{Key: "ALL_PROXY", Value: epCred.Raw, Endpoint: &epCred, Origin: "/Users/alice/.zshrc:42"},
					{Key: "https_proxy", Value: epCorp.Raw, Endpoint: &epCorp, Origin: "/home/bob/.bashrc:10"},
				},
			},
			GitConfig: &model.GitConfigData{
				Endpoints: []model.ProxyEndpoint{epGit},
				Entries: []model.GitProxyEntry{
					{Key: "http.https://github.com.proxy", Scope: "global", FilePath: `C:\Users\alice\.gitconfig`, Endpoint: epGit},
				},
			},
		},
		Findings: []model.Finding{
			{
				RuleID:      "R001",
				Severity:    model.SeverityConflict,
				Title:       "Dead Proxy Port",
				RootCause:   "Failed connecting via http://synth_user:synth_p4ssw0rd@10.24.1.5:7890 and fd00:1234::56",
				Evidence:    []string{"/Users/alice/.zshrc:42 -> http://synth_user:synth_p4ssw0rd@127.0.0.1:7890", `NO_PROXY="10.24.1.5,git.corp.internal" is missing: ::1`},
				FixCommands: []string{"# Edit /Users/alice/.zshrc:42", `export NO_PROXY='10.24.1.5,git.corp.internal,localhost,127.0.0.1,::1'`},
			},
		},
	}

	red := RedactReport(orig, Options{HomeDir: "/Users/alice"})
	if !red.Redacted {
		t.Fatalf("expected Redacted=true")
	}
	if orig.Redacted {
		t.Fatalf("original report should not be mutated")
	}

	rawJSON, err := json.Marshal(red)
	if err != nil {
		t.Fatalf("json marshal failed: %v", err)
	}
	outStr := string(rawJSON)

	// Synthetic secrets, home paths, private IPs, IPv6, and internal hosts must never appear in redacted JSON
	for _, forbidden := range []string{
		"synth_user", "synth_p4ssw0rd", "pac_secret", "synth_token_999", "abcdef0123456789abcdef",
		"/Users/alice", "/home/bob", `C:\Users\alice`,
		"10.24.1.5", "203.0.113.9", "fe80::1a2b:3c4d:5e6f:7788", "fd00:1234::56",
		"proxy.corp.internal", "gitlab.mycompany.local", "git.corp.internal", "sub.corp.internal",
	} {
		if strings.Contains(outStr, forbidden) {
			t.Errorf("redacted output leaked sensitive string %q", forbidden)
		}
	}

	// Safe tokens that MUST remain readable
	for _, keep := range []string{
		"127.0.0.1", "localhost", "198.18.0.1", "github.com",
		"~/.zshrc:42", "~/.bashrc:10", "~/.gitconfig",
		"http.https://github.com.proxy",
	} {
		if !bytes.Contains(rawJSON, []byte(keep)) {
			t.Errorf("redacted output unexpectedly stripped safe token %q", keep)
		}
	}
}

func TestRedactReport_ToolConfig(t *testing.T) {
	ep := model.ParseProxyEndpoint("http://synth_u:synth_p@proxy.corp.internal:7890", "tool:npm:proxy", "/Users/alice/.npmrc:2")
	r := model.Report{
		Snapshot: model.Snapshot{
			ToolConfig: &model.ToolConfigData{
				Endpoints: []model.ProxyEndpoint{ep},
				Entries: []model.ToolProxyEntry{
					{
						Tool:     "npm",
						Key:      "proxy",
						Origin:   "/Users/alice/.npmrc:2",
						Endpoint: ep,
					},
				},
			},
		},
	}
	red := RedactReport(r, Options{HomeDir: "/Users/alice"})
	rawJSON, err := json.Marshal(red)
	if err != nil {
		t.Fatalf("json marshal failed: %v", err)
	}
	out := string(rawJSON)
	for _, forbidden := range []string{"synth_u", "synth_p", "/Users/alice", "proxy.corp.internal"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("redacted ToolConfig leaked %q: %s", forbidden, out)
		}
	}
	if !strings.Contains(out, "~/.npmrc:2") {
		t.Errorf("expected redacted origin ~/.npmrc:2, got: %s", out)
	}
}
