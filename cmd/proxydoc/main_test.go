package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

func loadTestFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatalf("failed to read fixture %s: %v", name, err)
	}
	return string(b)
}

func TestCLI_EndToEndSplitBrainAndRedact(t *testing.T) {
	s, runner, fs, env, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Commands["scutil --proxy"] = sys.CmdResult{Stdout: loadTestFixture(t, "macos_scutil_disabled.txt")}
	runner.Commands["ifconfig"] = sys.CmdResult{Stdout: loadTestFixture(t, "macos_ifconfig_tun_active.txt")}
	runner.Commands["netstat -rn -f inet"] = sys.CmdResult{Stdout: loadTestFixture(t, "macos_netstat_tun_default.txt")}
	runner.Binaries["git"] = "/usr/bin/git"
	runner.Commands[`git config -z --show-origin --show-scope --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{
		Stdout: "global\x00file:/Users/alice/.gitconfig\x00http.proxy\nhttp://127.0.0.1:1087\x00" +
			"global\x00file:/Users/alice/.gitconfig-work\x00http.https://github.com.proxy\nsocks5h://127.0.0.1:7891\x00",
	}
	fs.Files["/Users/alice/.zshrc"] = []byte(loadTestFixture(t, "zshrc_sample.txt"))
	env.Vars["ALL_PROXY"] = "http://alice:secret_pw@127.0.0.1:7890"

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"--redact", "--json"}, s, &stdout, &stderr, false)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2 (stderr: %s)", code, stderr.String())
	}

	var rep model.Report
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if !rep.Redacted {
		t.Errorf("expected Redacted=true")
	}
	if strings.Contains(stdout.String(), "secret_pw") || strings.Contains(stdout.String(), "/Users/alice") {
		t.Errorf("redacted JSON leaked secret or home path:\n%s", stdout.String())
	}

	// Even WITHOUT --redact, --json must never expose plaintext proxy credentials
	stdout.Reset()
	code = run(context.Background(), []string{"--json"}, s, &stdout, &stderr, false)
	if code != 2 {
		t.Fatalf("unredacted json exit code = %d, want 2", code)
	}
	if strings.Contains(stdout.String(), "secret_pw") {
		t.Errorf("default --json leaked plaintext credential:\n%s", stdout.String())
	}
}

func TestCLI_HealthyStrictMarkdownAutoRedactAndFlags(t *testing.T) {
	s, runner, _, env, dialer := sys.NewMockSystem("darwin", "arm64")
	runner.Commands["scutil --proxy"] = sys.CmdResult{Stdout: loadTestFixture(t, "macos_scutil_disabled.txt")}
	runner.Commands["ifconfig"] = sys.CmdResult{Stdout: loadTestFixture(t, "macos_ifconfig_clean.txt")}
	runner.Commands["netstat -rn -f inet"] = sys.CmdResult{Stdout: loadTestFixture(t, "macos_netstat_clean.txt")}
	runner.Binaries["git"] = "/usr/bin/git"
	runner.Commands[`git config -z --show-origin --show-scope --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{ExitCode: 1}

	// Empty NO_COLOR env var must NOT disable ANSI colors per no-color.org spec
	env.Vars["NO_COLOR"] = ""

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{}, s, &stdout, &stderr, true)
	if code != 0 {
		t.Fatalf("clean exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "\033[") {
		t.Errorf("empty NO_COLOR should keep ANSI colors enabled")
	}

	// Warn-only state + internal domain in NO_PROXY -> --markdown auto-redacts by default
	env.Vars["http_proxy"] = "http://127.0.0.1:7890"
	env.Vars["NO_PROXY"] = "git.corp.internal,127.0.0.1"
	dialer.Results["127.0.0.1:7890"] = nil

	stdout.Reset()
	code = run(context.Background(), []string{"--markdown"}, s, &stdout, &stderr, false)
	if code != 0 {
		t.Fatalf("warn-only exit code = %d, want 0", code)
	}
	if !strings.Contains(stdout.String(), "R005") || !strings.Contains(stdout.String(), "redacted") {
		t.Errorf("expected R005 warning and auto-redacted markdown:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "git.corp.internal") {
		t.Errorf("auto-redacted markdown leaked internal host:\n%s", stdout.String())
	}

	// --markdown --raw opts out of full redaction
	stdout.Reset()
	code = run(context.Background(), []string{"--markdown", "--raw"}, s, &stdout, &stderr, false)
	if code != 0 || !strings.Contains(stdout.String(), "git.corp.internal") {
		t.Errorf("expected --markdown --raw to keep local internal host, got:\n%s", stdout.String())
	}

	stdout.Reset()
	code = run(context.Background(), []string{"--strict"}, s, &stdout, &stderr, false)
	if code != 2 {
		t.Fatalf("strict warn-only exit code = %d, want 2", code)
	}

	// --version
	stdout.Reset()
	code = run(context.Background(), []string{"--version"}, s, &stdout, &stderr, false)
	if code != 0 || !strings.Contains(stdout.String(), "proxydoc 0.1.0") {
		t.Fatalf("unexpected --version: code=%d out=%q", code, stdout.String())
	}

	// Invalid flag combo
	stderr.Reset()
	code = run(context.Background(), []string{"--json", "--markdown"}, s, &stdout, &stderr, false)
	if code != 1 {
		t.Fatalf("invalid flag combo exit code = %d, want 1", code)
	}

	// Unexpected positional args
	stderr.Reset()
	code = run(context.Background(), []string{"extra-arg"}, s, &stdout, &stderr, false)
	if code != 1 {
		t.Fatalf("unexpected positional arg exit code = %d, want 1", code)
	}
}
