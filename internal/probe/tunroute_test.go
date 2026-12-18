package probe

import (
	"context"
	"testing"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

func TestTUNRouteProbe_DarwinActiveFakeIP(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Commands["ifconfig"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_ifconfig_tun_active.txt"),
	}
	runner.Commands["netstat -rn -f inet"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_netstat_tun_default.txt"),
	}

	res := TUNRouteProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("Status = %q, want ok", res.Meta.Status)
	}
	var snap model.Snapshot
	res.Apply(&snap)
	if !snap.TUNRoute.Active || !snap.TUNRoute.FakeIPDetected || !snap.TUNRoute.DefaultViaTUN {
		t.Fatalf("unexpected TUNRoute: %+v", snap.TUNRoute)
	}
	if len(snap.TUNRoute.Interfaces) != 1 || snap.TUNRoute.Interfaces[0].Name != "utun4" {
		t.Fatalf("expected only utun4 active (dormant utun0/utun1 ignored), got: %+v", snap.TUNRoute.Interfaces)
	}
}

func TestTUNRouteProbe_DarwinRefsColsAndAbbreviatedFakeIP(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Commands["ifconfig"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_ifconfig_clean.txt"),
	}
	runner.Commands["netstat -rn -f inet"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_netstat_refs_cols.txt"),
	}

	res := TUNRouteProbe{}.Run(context.Background(), s)
	var snap model.Snapshot
	res.Apply(&snap)
	if !snap.TUNRoute.Active || !snap.TUNRoute.SplitDefaultViaTUN || !snap.TUNRoute.FakeIPDetected {
		t.Fatalf("expected 6-col netstat + abbreviated 198.18 to be detected, got: %+v", snap.TUNRoute)
	}
	if snap.TUNRoute.DefaultInterface != "utun4" {
		t.Fatalf("DefaultInterface = %q, want utun4", snap.TUNRoute.DefaultInterface)
	}
	if snap.TUNRoute.FakeIPCIDR != "198.18.0.0/16" {
		t.Fatalf("FakeIPCIDR = %q, want 198.18.0.0/16", snap.TUNRoute.FakeIPCIDR)
	}
}

func TestTUNRouteProbe_DarwinSplitDefault(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Commands["ifconfig"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_ifconfig_clean.txt"),
	}
	runner.Commands["netstat -rn -f inet"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_netstat_split_default.txt"),
	}

	res := TUNRouteProbe{}.Run(context.Background(), s)
	var snap model.Snapshot
	res.Apply(&snap)
	if !snap.TUNRoute.Active || !snap.TUNRoute.SplitDefaultViaTUN || !snap.TUNRoute.DefaultViaTUN {
		t.Fatalf("expected split-default TUN active, got: %+v", snap.TUNRoute)
	}
	if snap.TUNRoute.DefaultInterface != "utun3" {
		t.Fatalf("DefaultInterface = %q, want utun3", snap.TUNRoute.DefaultInterface)
	}
}

func TestTUNRouteProbe_DarwinTailscaleSplitTunnelNotActive(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Commands["ifconfig"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_ifconfig_tailscale.txt"),
	}
	runner.Commands["netstat -rn -f inet"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_netstat_clean.txt"),
	}

	res := TUNRouteProbe{}.Run(context.Background(), s)
	var snap model.Snapshot
	res.Apply(&snap)
	if snap.TUNRoute.Active {
		t.Fatalf("Tailscale non-default utun3 should NOT mark proxy TUN Active, got: %+v", snap.TUNRoute)
	}
	if len(snap.TUNRoute.Interfaces) != 1 || snap.TUNRoute.Interfaces[0].Name != "utun3" {
		t.Fatalf("expected utun3 still recorded in Interfaces, got: %+v", snap.TUNRoute.Interfaces)
	}
}

func TestTUNRouteProbe_DarwinCleanDormantUtun(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("darwin", "arm64")
	runner.Commands["ifconfig"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_ifconfig_clean.txt"),
	}
	runner.Commands["netstat -rn -f inet"] = sys.CmdResult{
		Stdout: loadFixture(t, "macos_netstat_clean.txt"),
	}

	res := TUNRouteProbe{}.Run(context.Background(), s)
	var snap model.Snapshot
	res.Apply(&snap)
	if snap.TUNRoute.Active {
		t.Fatalf("expected dormant utun0/utun1 not to trigger Active, got: %+v", snap.TUNRoute)
	}
}

func TestTUNRouteProbe_Linux(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("linux", "amd64")
	runner.Binaries["ip"] = "/sbin/ip"
	runner.Commands["ip -o addr show up"] = sys.CmdResult{
		Stdout: loadFixture(t, "linux_ip_addr_tun.txt"),
	}
	runner.Commands["ip route show"] = sys.CmdResult{
		Stdout: loadFixture(t, "linux_ip_route_tun.txt"),
	}

	res := TUNRouteProbe{}.Run(context.Background(), s)
	var snap model.Snapshot
	res.Apply(&snap)
	if !snap.TUNRoute.Active || !snap.TUNRoute.DefaultViaTUN || !snap.TUNRoute.FakeIPDetected {
		t.Fatalf("unexpected Linux TUNRoute: %+v", snap.TUNRoute)
	}
	if snap.TUNRoute.DefaultInterface != "Meta" {
		t.Fatalf("DefaultInterface = %q, want Meta", snap.TUNRoute.DefaultInterface)
	}

	// Split-default route on Linux when default goes via eth0
	runner.Commands["ip -o addr show up"] = sys.CmdResult{Stdout: "1: lo inet 127.0.0.1/8\n"}
	runner.Commands["ip route show"] = sys.CmdResult{
		Stdout: "default via 192.168.1.1 dev eth0\n0.0.0.0/1 dev tun0 scope link\n128.0.0.0/1 dev tun0 scope link\n",
	}
	res = TUNRouteProbe{}.Run(context.Background(), s)
	snap = model.Snapshot{}
	res.Apply(&snap)
	if !snap.TUNRoute.Active || !snap.TUNRoute.SplitDefaultViaTUN || snap.TUNRoute.DefaultInterface != "tun0" {
		t.Fatalf("expected Linux split-default via tun0, got: %+v", snap.TUNRoute)
	}

	// Clean route + WSL2 detection
	runner.Commands["ip route show"] = sys.CmdResult{
		Stdout: loadFixture(t, "linux_ip_route_clean.txt"),
	}
	s.FS.(*sys.MockFS).Files["/proc/version"] = []byte("Linux version 5.15.153.1-microsoft-standard-WSL2 (root@build)")
	res = TUNRouteProbe{}.Run(context.Background(), s)
	snap = model.Snapshot{}
	res.Apply(&snap)
	if snap.TUNRoute.Active {
		t.Fatalf("expected inactive TUN on clean Linux route: %+v", snap.TUNRoute)
	}
	if !snap.TUNRoute.IsWSL2 {
		t.Fatalf("expected IsWSL2=true for microsoft-standard-WSL2 /proc/version")
	}
}

func TestTUNRouteProbe_WindowsCleanAndFakeIP(t *testing.T) {
	s, runner, _, _, _ := sys.NewMockSystem("windows", "amd64")
	runner.Commands["route print -4"] = sys.CmdResult{
		Stdout: loadFixture(t, "windows_route_clean.txt"),
	}
	res := TUNRouteProbe{}.Run(context.Background(), s)
	if res.Meta.Status != model.ProbeStatusOK {
		t.Fatalf("Windows clean Status = %q, want ok", res.Meta.Status)
	}
	var snap model.Snapshot
	res.Apply(&snap)
	if snap.TUNRoute.Active {
		t.Fatalf("expected inactive TUN on clean Windows route with Radmin VPN: %+v", snap.TUNRoute)
	}
	if snap.TUNRoute.DefaultInterface != "10.11.60.6" {
		t.Fatalf("expected lowest-metric default interface 10.11.60.6, got %q", snap.TUNRoute.DefaultInterface)
	}

	// Localized Chinese Windows route print with Meta Fake-IP TUN
	runner.Commands["route print -4"] = sys.CmdResult{
		Stdout: loadFixture(t, "windows_route_tun_fakeip.txt"),
	}
	res = TUNRouteProbe{}.Run(context.Background(), s)
	snap = model.Snapshot{}
	res.Apply(&snap)
	if !snap.TUNRoute.Active || !snap.TUNRoute.DefaultViaTUN || !snap.TUNRoute.FakeIPDetected || snap.TUNRoute.FakeIPCIDR != "198.18.0.0/15" {
		t.Fatalf("expected active Windows Fake-IP TUN, got: %+v", snap.TUNRoute)
	}
	if len(snap.TUNRoute.Interfaces) != 1 || snap.TUNRoute.Interfaces[0].Name != "Meta" {
		t.Fatalf("expected Meta interface detected, got: %+v", snap.TUNRoute.Interfaces)
	}
}
