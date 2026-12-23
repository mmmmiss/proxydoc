package render

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
)

func sampleReport() model.Report {
	bFalse := false
	ep := model.ParseProxyEndpoint("http://127.0.0.1:7890", "env:ALL_PROXY", "~/.zshrc:42")
	ep.Reachable = &bFalse
	ep.DialStatus = model.DialStatusRefused
	return model.Report{
		Version:    "0.1.0",
		OS:         "darwin",
		Arch:       "arm64",
		DurationMs: 12,
		Summary:    model.Summary{Status: model.SeverityConflict, ConflictCount: 1},
		Snapshot: model.Snapshot{
			Probes: map[string]model.ProbeResult{
				"sysproxy":  {Name: "sysproxy", Status: model.ProbeStatusOK},
				"tunroute":  {Name: "tunroute", Status: model.ProbeStatusOK},
				"shellenv":  {Name: "shellenv", Status: model.ProbeStatusOK},
				"gitconfig": {Name: "gitconfig", Status: model.ProbeStatusOK},
			},
			SystemProxy: &model.SystemProxyData{Backend: "macOS scutil", Enabled: false},
			TUNRoute:    &model.TUNRouteData{Active: true, FakeIPDetected: true, FakeIPCIDR: "198.18.0.0/15", DefaultViaTUN: true, Interfaces: []model.TUNInterface{{Name: "utun4", Up: true}}},
			ShellEnv: &model.ShellEnvData{
				Endpoints: []model.ProxyEndpoint{ep},
				Vars:      []model.EnvVarEntry{{Key: "ALL_PROXY", Value: ep.Raw, Endpoint: &ep, Origin: "~/.zshrc:42"}},
			},
			GitConfig: &model.GitConfigData{},
		},
		Findings: []model.Finding{
			{
				RuleID:      "R002",
				Severity:    model.SeverityConflict,
				Title:       "TUN + Stale Env Split-Brain",
				RootCause:   "Active TUN mode is routing traffic, but Shell Env forces CLI tools into a dead port.",
				FixCommands: []string{"unset ALL_PROXY", "# Edit ~/.zshrc:42"},
			},
		},
	}
}

func TestRenderTerminal_NoColorColorTimeoutAndIncomplete(t *testing.T) {
	rep := sampleReport()

	var plain bytes.Buffer
	if err := RenderTerminal(&plain, rep, true); err != nil {
		t.Fatalf("RenderTerminal error: %v", err)
	}
	out := plain.String()
	if strings.Contains(out, "\033[") {
		t.Errorf("expected no ANSI codes in noColor mode")
	}
	for _, want := range []string{"proxydoc v0.1.0", "LAYER MATRIX", "Toolchains", "utun4 active", "ALL_PROXY=http://127.0.0.1:7890 (port closed)", "R002", "unset ALL_PROXY"} {
		if !strings.Contains(out, want) {
			t.Errorf("terminal output missing %q:\n%s", want, out)
		}
	}

	var colored bytes.Buffer
	if err := RenderTerminal(&colored, rep, false); err != nil {
		t.Fatalf("RenderTerminal colored error: %v", err)
	}
	if !strings.Contains(colored.String(), "\033[") {
		t.Errorf("expected ANSI color codes when noColor=false")
	}

	// Probe error should surface incomplete diagnosis warning
	cleanErrRep := model.Report{
		Version: "0.1.0",
		OS:      "darwin",
		Arch:    "arm64",
		Summary: model.Summary{Status: model.SeverityOK},
		Snapshot: model.Snapshot{
			Probes: map[string]model.ProbeResult{
				"sysproxy": {Name: "sysproxy", Status: model.ProbeStatusError, Detail: "scutil failed"},
			},
		},
	}
	plain.Reset()
	if err := RenderTerminal(&plain, cleanErrRep, true); err != nil {
		t.Fatalf("RenderTerminal errRep failed: %v", err)
	}
	if !strings.Contains(plain.String(), "incomplete: sysproxy probe failed") {
		t.Errorf("expected incomplete probe note, got:\n%s", plain.String())
	}
}

func TestRenderJSON_ValidAndDeterministic(t *testing.T) {
	rep := sampleReport()
	var buf bytes.Buffer
	if err := RenderJSON(&buf, rep); err != nil {
		t.Fatalf("RenderJSON error: %v", err)
	}
	var decoded model.Report
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if decoded.Summary.ConflictCount != 1 || len(decoded.Findings) != 1 {
		t.Fatalf("unexpected decoded report: %+v", decoded)
	}
}

func TestRenderMarkdown(t *testing.T) {
	rep := sampleReport()
	rep.Redacted = true
	var buf bytes.Buffer
	if err := RenderMarkdown(&buf, rep); err != nil {
		t.Fatalf("RenderMarkdown error: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "| Layer | Status | Detail |") || !strings.Contains(out, "| Toolchains |") || !strings.Contains(out, "**[CONFLICT] R002") {
		t.Errorf("unexpected markdown output:\n%s", out)
	}
}
