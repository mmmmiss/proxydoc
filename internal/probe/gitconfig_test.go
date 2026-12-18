package probe

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

func buildGitZOutput(records [][3]string) string {
	var b strings.Builder
	for _, rec := range records {
		b.WriteString(rec[0])
		b.WriteByte(0)
		b.WriteString(rec[1])
		b.WriteByte(0)
		b.WriteString(rec[2])
		b.WriteByte(0)
	}
	return b.String()
}

func TestGitConfigProbe_NullDelimitedAllScopesAndSpecialCases(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Binaries["git"] = "/usr/bin/git"

	zOut := buildGitZOutput([][3]string{
		{"system", "file:/etc/gitconfig", "http.proxy\nhttp://127.0.0.1:8080"},
		{"global", "file:/Users/alice/.gitconfig", "http.proxy\nhttp://127.0.0.1:1087"},
		{"global", "file:/Users/alice/my configs/include.cfg", "https.proxy\nhttp://user%40corp:p%23ss%26word@127.0.0.1:7890?a=1&b=2"},
		{"global", "file:/Users/alice/.gitconfig-work", "http.https://github.com.proxy\nsocks5h://127.0.0.1:7891"},
		{"local", "file:/Users/alice/work repo/.git/config", "http.https://internal.corp.proxy\n"},
		{"worktree", "file:/Users/alice/work repo/.git/worktrees/feat/config.worktree", "http.proxy\nhttp://127.0.0.1:9000"},
	})

	runner.Commands[`git config -z --show-origin --show-scope --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{
		Stdout: zOut,
	}

	res := GitConfigProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("Status = %q, want ok (detail: %s)", res.Meta.Status, res.Meta.Detail)
	}

	var snap model.Snapshot
	res.Apply(&snap)
	if len(snap.GitConfig.Entries) != 6 {
		t.Fatalf("got %d entries, want 6", len(snap.GitConfig.Entries))
	}

	// Verify system, global, included paths with spaces, URL special chars, empty override, worktree
	if snap.GitConfig.Entries[0].Scope != "system" || snap.GitConfig.Entries[0].IsIncluded {
		t.Errorf("entry[0] system unexpected: %+v", snap.GitConfig.Entries[0])
	}
	if snap.GitConfig.Entries[1].Scope != "global" || snap.GitConfig.Entries[1].IsIncluded {
		t.Errorf("entry[1] global unexpected: %+v", snap.GitConfig.Entries[1])
	}
	eInc := snap.GitConfig.Entries[2]
	if !eInc.IsIncluded || eInc.FilePath != "/Users/alice/my configs/include.cfg" {
		t.Errorf("entry[2] path with spaces / include unexpected: %+v", eInc)
	}
	if !eInc.Endpoint.HasAuth || strings.Contains(eInc.Endpoint.Raw, "word") || eInc.Endpoint.Port != 7890 {
		t.Errorf("entry[2] special char URL parsing/credential strip failed: %+v", eInc.Endpoint)
	}
	eIncIf := snap.GitConfig.Entries[3]
	if !eIncIf.IsIncluded || eIncIf.Key != "http.https://github.com.proxy" {
		t.Errorf("entry[3] includeIf / URL subsection unexpected: %+v", eIncIf)
	}
	eDisabled := snap.GitConfig.Entries[4]
	if !eDisabled.Disabled || eDisabled.FilePath != "/Users/alice/work repo/.git/config" {
		t.Errorf("entry[4] empty override must set Disabled=true: %+v", eDisabled)
	}
	if len(snap.GitConfig.Endpoints) != 5 {
		t.Errorf("empty override must NOT be added to Endpoints for TCP dialing, got %d endpoints", len(snap.GitConfig.Endpoints))
	}
	eWT := snap.GitConfig.Entries[5]
	if eWT.Scope != "worktree" || eWT.IsIncluded {
		t.Errorf("entry[5] worktree unexpected: %+v", eWT)
	}
}

func TestGitConfigProbe_FallbackLegacyGitAndErrors(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Binaries["git"] = "/usr/bin/git"

	// Git < 2.26 returns exit code 129 for --show-scope
	runner.Commands[`git config -z --show-origin --show-scope --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{
		ExitCode: 129,
		Err:      errors.New("unknown option show-scope"),
	}
	runner.Commands[`git config -z --show-origin --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{
		Stdout: "file:/Users/alice/.gitconfig\x00http.proxy\nhttp://127.0.0.1:7890\x00",
	}

	res := GitConfigProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("fallback Status = %q, want ok", res.Meta.Status)
	}
	var snap model.Snapshot
	res.Apply(&snap)
	if len(snap.GitConfig.Entries) != 1 || snap.GitConfig.Entries[0].Scope != "global" {
		t.Fatalf("fallback entries = %+v", snap.GitConfig.Entries)
	}

	// Config read failure (e.g. exit code 128)
	runner.Commands[`git config -z --show-origin --show-scope --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{
		ExitCode: 128,
		Err:      errors.New("bad config file"),
	}
	res = GitConfigProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusError {
		t.Fatalf("read failure Status = %q, want error", res.Meta.Status)
	}
}

func TestGitConfigProbe_RealGitBinaryIncludeAndEmptyOverride(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary not installed")
	}

	dir := t.TempDir()
	incPath := filepath.Join(dir, "extra with spaces.gitconfig")
	if err := os.WriteFile(incPath, []byte("[http \"https://example.com\"]\n\tproxy = http://127.0.0.1:7899\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mainCfg := filepath.Join(dir, "main.gitconfig")
	cfgBody := "[include]\n\tpath = " + filepath.ToSlash(incPath) + "\n[http]\n\tproxy = http://127.0.0.1:7890\n[http \"https://internal.corp\"]\n\tproxy = \"\"\n"
	if err := os.WriteFile(mainCfg, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(gitBin, "config", "-z", "--file", mainCfg, "--includes", "--show-origin", "--show-scope", "--get-regexp", `^(http|https)(\..+)?\.proxy$`)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("real git config -z failed: %v", err)
	}

	data := parseGitConfigNull(string(out), true)
	if len(data.Entries) != 3 {
		t.Fatalf("expected 3 real git config entries (including empty override and include), got %d: %+v", len(data.Entries), data.Entries)
	}
	if !data.Entries[2].Disabled {
		t.Errorf("expected real git empty override to set Disabled=true: %+v", data.Entries[2])
	}
}
