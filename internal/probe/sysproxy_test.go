package probe

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

func loadFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatalf("failed to load fixture %s: %v", name, err)
	}
	return string(b)
}

func TestSysProxyProbe_DarwinEnabledAndScopedNotOverwritten(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Commands["scutil --proxy"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_scutil_enabled.txt"),
	}

	res := SysProxyProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("Status = %q, want ok (detail: %s)", res.Meta.Status, res.Meta.Detail)
	}

	var snap model.Snapshot
	res.Apply(&snap)
	if snap.SystemProxy == nil || !snap.SystemProxy.Enabled {
		t.Fatalf("expected SystemProxy.Enabled = true")
	}
	if len(snap.SystemProxy.Endpoints) != 3 {
		t.Fatalf("got %d endpoints, want 3", len(snap.SystemProxy.Endpoints))
	}
	if len(snap.SystemProxy.ExceptionsList) != 5 {
		t.Fatalf("got %d exceptions, want 5", len(snap.SystemProxy.ExceptionsList))
	}

	// __SCOPED__ block must NOT overwrite top-level HTTPEnable=1 or ExceptionsList,
	// and PAC URL secrets must be stripped unconditionally.
	runner.Commands["scutil --proxy"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_scutil_scoped.txt"),
	}
	res = SysProxyProbe{}.Run(context.Background(), s)
	snap = model.Snapshot{}
	res.Apply(&snap)
	if !snap.SystemProxy.Enabled || len(snap.SystemProxy.Endpoints) != 2 {
		t.Fatalf("top-level scutil keys were overwritten by __SCOPED__: %+v", snap.SystemProxy)
	}
	if len(snap.SystemProxy.ExceptionsList) != 3 {
		t.Fatalf("ExceptionsList overwritten by __SCOPED__: %+v", snap.SystemProxy.ExceptionsList)
	}
	if !snap.SystemProxy.PACEnabled || strings.Contains(snap.SystemProxy.PACURL, "supersecret") || strings.Contains(snap.SystemProxy.PACURL, "user:pass") {
		t.Fatalf("PACURL leaked credentials or token: %q", snap.SystemProxy.PACURL)
	}
}

func TestSysProxyProbe_DarwinDisabledAndPAC(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Commands["scutil --proxy"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_scutil_disabled.txt"),
	}
	res := SysProxyProbe{}.Run(context.Background(), s)
	var snap model.Snapshot
	res.Apply(&snap)
	if snap.SystemProxy.Enabled || snap.SystemProxy.PACEnabled {
		t.Fatalf("expected disabled and no PAC")
	}

	runner.Commands["scutil --proxy"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_scutil_pac.txt"),
	}
	res = SysProxyProbe{}.Run(context.Background(), s)
	snap = model.Snapshot{}
	res.Apply(&snap)
	if !snap.SystemProxy.PACEnabled || snap.SystemProxy.PACURL != "http://127.0.0.1:7890/proxy.pac" {
		t.Fatalf("unexpected PAC state: %+v", snap.SystemProxy)
	}
}

func TestSysProxyProbe_LinuxGNOMENonGNOMEAndUseSameProxy(t *testing.T) {
	// Headless (no gsettings)
	s, runner, _, env, _ := sys.NewMockSystem("linux", "amd64")
	res := SysProxyProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusUnavailable {
		t.Fatalf("headless Status = %q, want unavailable", res.Meta.Status)
	}

	// Non-GNOME desktop (KDE) with gsettings installed must report unavailable, not "disabled (Linux gsettings)"
	runner.Binaries["gsettings"] = "/usr/bin/gsettings"
	env.Vars["XDG_CURRENT_DESKTOP"] = "KDE"
	res = SysProxyProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusUnavailable || !strings.Contains(res.Meta.Detail, "non-GNOME desktop") {
		t.Fatalf("KDE Status = %q Detail = %q, want unavailable non-GNOME", res.Meta.Status, res.Meta.Detail)
	}

	// GNOME manual with use-same-proxy = true
	env.Vars["XDG_CURRENT_DESKTOP"] = "ubuntu:GNOME"
	runner.Commands["gsettings get org.gnome.system.proxy mode"] = sys.CmdResult{Stdout: "'manual'\n"}
	runner.Commands["gsettings get org.gnome.system.proxy use-same-proxy"] = sys.CmdResult{Stdout: "true\n"}
	runner.Commands["gsettings get org.gnome.system.proxy.http host"] = sys.CmdResult{Stdout: "'127.0.0.1'\n"}
	runner.Commands["gsettings get org.gnome.system.proxy.http port"] = sys.CmdResult{Stdout: "7890\n"}
	runner.Commands["gsettings get org.gnome.system.proxy.https host"] = sys.CmdResult{Stdout: "''\n"}
	runner.Commands["gsettings get org.gnome.system.proxy.https port"] = sys.CmdResult{Stdout: "0\n"}
	runner.Commands["gsettings get org.gnome.system.proxy.socks host"] = sys.CmdResult{Stdout: "''\n"}
	runner.Commands["gsettings get org.gnome.system.proxy.socks port"] = sys.CmdResult{Stdout: "0\n"}
	runner.Commands["gsettings get org.gnome.system.proxy ignore-hosts"] = sys.CmdResult{Stdout: "['localhost', '127.0.0.0/8']\n"}

	res = SysProxyProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("GNOME Status = %q, want ok", res.Meta.Status)
	}
	var snap model.Snapshot
	res.Apply(&snap)
	if !snap.SystemProxy.Enabled || len(snap.SystemProxy.Endpoints) != 2 {
		t.Fatalf("expected 2 endpoints via use-same-proxy, got: %+v", snap.SystemProxy)
	}

	// D-Bus error degrades gracefully
	runner.Commands["gsettings get org.gnome.system.proxy mode"] = sys.CmdResult{ExitCode: 1, Err: errors.New("no dbus")}
	res = SysProxyProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusUnavailable {
		t.Fatalf("D-Bus failure Status = %q, want unavailable", res.Meta.Status)
	}
}

func TestSysProxyProbe_WindowsWinINET(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("windows", "amd64")
	runner.Commands[`reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`] = sys.CmdResult{
		Stdout: loadFixture(t, "windows_reg_proxy_enabled.txt"),
	}

	res := SysProxyProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("Status = %q, want ok (detail: %s)", res.Meta.Status, res.Meta.Detail)
	}
	var snap model.Snapshot
	res.Apply(&snap)
	if !snap.SystemProxy.Enabled || len(snap.SystemProxy.Endpoints) != 1 || snap.SystemProxy.Endpoints[0].Port != 7897 {
		t.Fatalf("unexpected Windows proxy data: %+v", snap.SystemProxy)
	}
	if !snap.SystemProxy.PACEnabled || strings.Contains(snap.SystemProxy.PACURL, "secret123") || strings.Contains(snap.SystemProxy.PACURL, "user:pass") {
		t.Fatalf("Windows PACURL leaked secrets: %q", snap.SystemProxy.PACURL)
	}
	if len(snap.SystemProxy.ExceptionsList) != 4 {
		t.Fatalf("expected 4 ProxyOverride items, got %v", snap.SystemProxy.ExceptionsList)
	}

	// Per-protocol ProxyServer syntax
	runner.Commands[`reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`] = sys.CmdResult{
		Stdout: loadFixture(t, "windows_reg_proxy_perproto.txt"),
	}
	res = SysProxyProbe{}.Run(context.Background(), s)
	snap = model.Snapshot{}
	res.Apply(&snap)
	if len(snap.SystemProxy.Endpoints) != 3 || snap.SystemProxy.Endpoints[2].Scheme != "socks5" {
		t.Fatalf("unexpected per-protocol Windows endpoints: %+v", snap.SystemProxy.Endpoints)
	}
}

func TestSysProxyProbe_UnsupportedOS(t *testing.T) {
	s, _, _, _, _ := sys.NewMockSystem("freebsd", "amd64")
	res := SysProxyProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusUnsupported {
		t.Fatalf("Status = %q, want unsupported", res.Meta.Status)
	}
}
