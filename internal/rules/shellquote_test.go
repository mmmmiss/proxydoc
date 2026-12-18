package rules

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
)

func TestShellQuote_SpecialCharacters(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: "''"},
		{name: "spaces", in: "/Users/alice/my configs/git.cfg", want: "'/Users/alice/my configs/git.cfg'"},
		{name: "single quote", in: "/Users/o'malley/.gitconfig", want: `'/Users/o'\''malley/.gitconfig'`},
		{name: "dollar home", in: "$HOME/proxy/$USER", want: "'$HOME/proxy/$USER'"},
		{name: "backtick and cmd sub", in: "`id`;$(whoami)\\path", want: "'`id`;$(whoami)\\path'"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := shellQuote(tc.in); got != tc.want {
				t.Errorf("shellQuote(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestShellQuote_RealPOSIXShellRoundTrip(t *testing.T) {
	shBin, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("POSIX sh not available on this host")
	}

	payloads := []string{
		"",
		"simple.corp.internal,localhost,127.0.0.1,::1",
		"/Users/alice/my configs/include.cfg",
		"/Users/o'malley/work's/.gitconfig",
		"$HOME/configs/$USER",
		"`touch /tmp/pwned`",
		"$(uname -a)",
		`foo\bar\baz`,
		`a 'b' "$HOME" $(id) ` + "`echo hi`" + ` c\d`,
	}

	for _, p := range payloads {
		cmdStr := "printf '%s' " + shellQuote(p)
		out, err := exec.Command(shBin, "-c", cmdStr).Output()
		if err != nil {
			t.Fatalf("sh -c %q failed: %v", cmdStr, err)
		}
		if string(out) != p {
			t.Errorf("round-trip mismatch for %q: got %q (cmd: %s)", p, string(out), cmdStr)
		}
	}
}

func TestR004AndR005_SafeShellEscaping(t *testing.T) {
	epDead := model.ParseProxyEndpoint("http://127.0.0.1:1087", "git:http.proxy", "")
	epDead.Reachable = boolPtr(false)
	epDead.DialStatus = model.DialStatusRefused

	specialPaths := []string{
		"/Users/alice/my configs/proxy.cfg",
		"/Users/o'malley/work/.gitconfig-inc",
		"/tmp/$HOME/dir/.gitconfig-inc",
		"/tmp/`id`/dir/.gitconfig-inc",
		"/tmp/$(whoami)/dir/.gitconfig-inc",
	}

	for _, p := range specialPaths {
		snap := model.Snapshot{
			GitConfig: &model.GitConfigData{
				Entries: []model.GitProxyEntry{
					{
						Key:        "http.https://corp$1.internal.proxy",
						Scope:      "global",
						FilePath:   p,
						IsIncluded: true,
						Endpoint:   epDead,
					},
				},
			},
		}
		findings, _ := Evaluate(snap, DefaultRules())
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding for %q, got %+v", p, findings)
		}
		fix := findings[0].FixCommands[0]
		wantPrefix := "git config --file " + shellQuote(p) + " --unset " + shellQuote("http.https://corp$1.internal.proxy")
		if fix != wantPrefix {
			t.Errorf("R004 fix = %q, want %q", fix, wantPrefix)
		}
	}

	// R005 with special characters in NO_PROXY must preserve original entries and single-quote safely.
	epAlive := model.ParseProxyEndpoint("http://127.0.0.1:7890", "env:http_proxy", "")
	epAlive.Reachable = boolPtr(true)
	epAlive.DialStatus = model.DialStatusListening

	specialNoProxy := `corp'1.internal,$HOME,` + "`id`" + `,$(whoami),a\b`
	snap := model.Snapshot{
		ShellEnv: &model.ShellEnvData{
			Endpoints: []model.ProxyEndpoint{epAlive},
			Vars:      []model.EnvVarEntry{{Key: "http_proxy", Value: epAlive.Raw, Endpoint: &epAlive}},
			NoProxyUC: specialNoProxy,
		},
	}
	findings := NoProxyLeakRule{}.Evaluate(snap)
	if len(findings) != 1 {
		t.Fatalf("expected 1 R005 finding, got %+v", findings)
	}
	fix := findings[0].FixCommands[0]
	wantFix := "export NO_PROXY=" + shellQuote(specialNoProxy+",localhost,127.0.0.1,::1")
	if fix != wantFix {
		t.Errorf("R005 fix = %q, want %q", fix, wantFix)
	}
	if !strings.Contains(fix, "corp'\\''1.internal") || !strings.Contains(fix, "$HOME") {
		t.Errorf("R005 fix did not safely escape single quote or $HOME: %q", fix)
	}
}
