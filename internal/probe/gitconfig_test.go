package probe

import (
	"context"
	"errors"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

func TestGitConfigProbe_ScopeIncludeAndFallback(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Binaries["git"] = "/usr/bin/git"
	runner.Commands[`git config --show-origin --show-scope --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{
		Stdout: loadFixture(t, "gitconfig_scope_include.txt"),
	}

	res := GitConfigProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("Status = %q, want ok (detail: %s)", res.Meta.Status, res.Meta.Detail)
	}

	var snap model.Snapshot
	res.Apply(&snap)
	// 4th line has empty value (disable override) and should be skipped -> 3 entries
	if len(snap.GitConfig.Entries) != 3 {
		t.Fatalf("got %d entries, want 3", len(snap.GitConfig.Entries))
	}

	e0 := snap.GitConfig.Entries[0]
	if e0.Scope != "global" || e0.IsIncluded {
		t.Errorf("entry[0] unexpected: %+v", e0)
	}
	e1 := snap.GitConfig.Entries[1]
	if e1.Scope != "global" || !e1.IsIncluded || e1.FilePath != "/Users/alice/.gitconfig-work" {
		t.Errorf("entry[1] expected global included file, got: %+v", e1)
	}
	e2 := snap.GitConfig.Entries[2]
	if e2.Scope != "local" || e2.IsIncluded {
		t.Errorf("entry[2] expected local non-included, got: %+v", e2)
	}

	// Fallback when git < 2.26 returns exit 129 for --show-scope
	runner.Commands[`git config --show-origin --show-scope --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{
		ExitCode: 129,
		Err:      errors.New("unknown option show-scope"),
	}
	runner.Commands[`git config --show-origin --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{
		Stdout: loadFixture(t, "gitconfig_origin_sample.txt"),
	}
	res = GitConfigProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("fallback Status = %q, want ok", res.Meta.Status)
	}
	snap = model.Snapshot{}
	res.Apply(&snap)
	if len(snap.GitConfig.Entries) != 3 {
		t.Fatalf("fallback got %d entries, want 3", len(snap.GitConfig.Entries))
	}
}

func TestGitConfigProbe_EmptyAndMissingGit(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("linux", "amd64")
	res := GitConfigProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusUnavailable {
		t.Fatalf("missing git Status = %q, want unavailable", res.Meta.Status)
	}

	runner.Binaries["git"] = "/usr/bin/git"
	runner.Commands[`git config --show-origin --show-scope --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{
		ExitCode: 1,
		Err:      errors.New("exit status 1"),
	}
	res = GitConfigProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("empty git config Status = %q, want ok", res.Meta.Status)
	}
}
