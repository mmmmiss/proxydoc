package probe

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

func TestCollect_ConcurrentAndDialClassification(t *testing.T) {
	s, runner, _, env, dialer := sys.NewMockSystem("darwin", "arm64")
	runner.Commands["scutil --proxy"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_scutil_disabled.txt"),
	}
	runner.Commands["ifconfig"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_ifconfig_clean.txt"),
	}
	runner.Commands["netstat -rn -f inet"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_netstat_clean.txt"),
	}
	runner.Binaries["git"] = "/usr/bin/git"
	runner.Commands[`git config -z --show-origin --show-scope --get-regexp ^(http|https)(\..+)?\.proxy$`] = sys.CmdResult{
		ExitCode: 1,
	}

	env.Vars["http_proxy"] = "http://127.0.0.1:7890"
	env.Vars["all_proxy"] = "http://127.0.0.1:7891"
	env.Vars["https_proxy"] = "http://proxy.corp.internal:3128"
	dialer.Results["127.0.0.1:7890"] = nil
	dialer.Results["127.0.0.1:7891"] = context.DeadlineExceeded

	snap := Collect(context.Background(), s, DefaultProbes(), 2*time.Second, 300*time.Millisecond)

	if len(snap.Probes) != 4 {
		t.Fatalf("got %d probe results, want 4", len(snap.Probes))
	}
	if len(dialer.Dialed) != 2 {
		t.Fatalf("expected 2 loopback addresses dialed (remote skipped), got %v", dialer.Dialed)
	}
	ep0 := snap.ShellEnv.Endpoints[0]
	if ep0.Reachable == nil || !*ep0.Reachable || ep0.DialStatus != model.DialStatusListening {
		t.Errorf("ep0 = %+v, want DialStatusListening", ep0)
	}
	ep1 := snap.ShellEnv.Endpoints[1]
	if ep1.Reachable != nil || ep1.DialStatus != model.DialStatusUnknown {
		t.Errorf("remote ep1 = %+v, want Reachable=nil and DialStatusUnknown", ep1)
	}
	ep2 := snap.ShellEnv.Endpoints[2]
	if ep2.Reachable == nil || *ep2.Reachable || ep2.DialStatus != model.DialStatusTimeout {
		t.Errorf("ep2 = %+v, want DialStatusTimeout", ep2)
	}

	// Verify refused classification
	if got := classifyDialError(errors.New("dial tcp 127.0.0.1:1087: connect: connection refused")); got != model.DialStatusRefused {
		t.Errorf("classifyDialError(refused) = %q, want refused", got)
	}
}
