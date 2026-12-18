package probe

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

// TUNRouteProbe inspects active TUN interfaces, Fake-IP routes, and default route takeover.
type TUNRouteProbe struct{}

func (TUNRouteProbe) Name() string { return "tunroute" }

func (p TUNRouteProbe) Run(ctx context.Context, s sys.System) Result {
	switch s.GOOS {
	case "darwin":
		return p.runDarwin(ctx, s)
	case "linux":
		return p.runLinux(ctx, s)
	default:
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusUnsupported,
				Detail: "unsupported OS: " + s.GOOS,
			},
		}
	}
}

func (p TUNRouteProbe) runDarwin(ctx context.Context, s sys.System) Result {
	ifRes := s.Runner.Run(ctx, "ifconfig")
	nsRes := s.Runner.Run(ctx, "netstat", "-rn", "-f", "inet")

	if ifRes.Err != nil && nsRes.Err != nil {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusError,
				Detail: fmt.Sprintf("ifconfig and netstat failed: %v", ifRes.Err),
			},
		}
	}

	data := parseDarwinTUNRoute(ifRes.Stdout, nsRes.Stdout)
	return Result{
		Meta: model.ProbeResult{
			Name:   p.Name(),
			Status: model.ProbeStatusOK,
			Detail: formatTUNDetail(data),
		},
		Apply: func(snap *model.Snapshot) {
			snap.TUNRoute = &data
		},
	}
}

var darwinIfaceHeaderRe = regexp.MustCompile(`^([a-zA-Z0-9]+):\s+flags=.*<([^>]*)>`)

func parseDarwinTUNRoute(ifconfigOut, netstatOut string) model.TUNRouteData {
	data := model.TUNRouteData{}

	routedIfaces := make(map[string]bool)
	var hasSplitLow, hasSplitHigh bool
	var splitLowIface, splitHighIface string
	var primaryDefaultIface, scopedDefaultIface string

	flagsCol := 2
	netifCol := 3

	for _, rawLine := range strings.Split(netstatOut, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 4 {
			continue
		}
		if fields[0] == "Destination" {
			for idx, col := range fields {
				if col == "Flags" {
					flagsCol = idx
				} else if col == "Netif" {
					netifCol = idx
				}
			}
			continue
		}
		if len(fields) <= netifCol || len(fields) <= flagsCol {
			continue
		}

		dest := fields[0]
		flags := fields[flagsCol]
		netif := fields[netifCol]

		if dest == "default" {
			isIfScoped := strings.Contains(flags, "I")
			if !isIfScoped && primaryDefaultIface == "" {
				primaryDefaultIface = netif
			} else if scopedDefaultIface == "" {
				scopedDefaultIface = netif
			}
			if !isIfScoped && strings.HasPrefix(netif, "utun") {
				data.DefaultViaTUN = true
				routedIfaces[netif] = true
			}
		}
		if dest == "0/1" && strings.HasPrefix(netif, "utun") {
			hasSplitLow = true
			splitLowIface = netif
			routedIfaces[netif] = true
		}
		if (dest == "128.0/1" || dest == "128.0.0.0/1") && strings.HasPrefix(netif, "utun") {
			hasSplitHigh = true
			splitHighIface = netif
			routedIfaces[netif] = true
		}
		if isFakeIPPrefix(dest) && strings.HasPrefix(netif, "utun") {
			data.FakeIPDetected = true
			if data.FakeIPCIDR == "" {
				data.FakeIPCIDR = normalizeFakeIPCIDR(dest)
			}
			routedIfaces[netif] = true
		}
	}

	if primaryDefaultIface != "" {
		data.DefaultInterface = primaryDefaultIface
	} else {
		data.DefaultInterface = scopedDefaultIface
		if strings.HasPrefix(scopedDefaultIface, "utun") {
			data.DefaultViaTUN = true
			routedIfaces[scopedDefaultIface] = true
		}
	}

	if hasSplitLow && hasSplitHigh && splitLowIface == splitHighIface {
		data.SplitDefaultViaTUN = true
		data.DefaultViaTUN = true
		if data.DefaultInterface == "" || !strings.HasPrefix(data.DefaultInterface, "utun") {
			data.DefaultInterface = splitLowIface
		}
	}

	// Parse ifconfig blocks, filtering out dormant IPv6-only utun0/utun1 interfaces.
	var curName string
	var curUp bool
	var curIPv4 string
	flushIface := func() {
		if curName == "" || !strings.HasPrefix(curName, "utun") {
			return
		}
		if curUp && (curIPv4 != "" || routedIfaces[curName]) {
			data.Interfaces = append(data.Interfaces, model.TUNInterface{
				Name: curName,
				IPv4: curIPv4,
				Up:   curUp,
			})
			if isFakeIPPrefix(curIPv4) && !data.FakeIPDetected {
				data.FakeIPDetected = true
				data.FakeIPCIDR = "198.18.0.0/15"
			}
		}
	}

	for _, rawLine := range strings.Split(ifconfigOut, "\n") {
		if rawLine == "" {
			continue
		}
		if !strings.HasPrefix(rawLine, "\t") && !strings.HasPrefix(rawLine, " ") {
			flushIface()
			curName = ""
			curUp = false
			curIPv4 = ""
			if m := darwinIfaceHeaderRe.FindStringSubmatch(rawLine); m != nil {
				curName = m[1]
				curUp = strings.Contains(m[2], "UP")
			}
			continue
		}
		if curName != "" {
			trimmed := strings.TrimSpace(rawLine)
			if strings.HasPrefix(trimmed, "inet ") {
				fields := strings.Fields(trimmed)
				if len(fields) >= 2 {
					curIPv4 = fields[1]
				}
			}
		}
	}
	flushIface()

	// Only classify TUN proxy routing as Active when it takes over default traffic
	// or carries a Fake-IP range (avoiding false positives from Tailscale / split-tunnel VPNs).
	data.Active = data.DefaultViaTUN || data.FakeIPDetected
	return data
}

func (p TUNRouteProbe) runLinux(ctx context.Context, s sys.System) Result {
	if _, err := s.Runner.LookPath("ip"); err != nil {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusUnavailable,
				Detail: "ip command not found",
			},
		}
	}

	addrRes := s.Runner.Run(ctx, "ip", "-o", "addr", "show", "up")
	routeRes := s.Runner.Run(ctx, "ip", "route", "show")
	if addrRes.Err != nil && routeRes.Err != nil {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusError,
				Detail: fmt.Sprintf("ip addr/route failed: %v", addrRes.Err),
			},
		}
	}

	data := parseLinuxTUNRoute(addrRes.Stdout, routeRes.Stdout)
	return Result{
		Meta: model.ProbeResult{
			Name:   p.Name(),
			Status: model.ProbeStatusOK,
			Detail: formatTUNDetail(data),
		},
		Apply: func(snap *model.Snapshot) {
			snap.TUNRoute = &data
		},
	}
}

func parseLinuxTUNRoute(addrOut, routeOut string) model.TUNRouteData {
	data := model.TUNRouteData{}
	seenIfaces := make(map[string]bool)

	for _, rawLine := range strings.Split(addrOut, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 4 {
			continue
		}
		ifName := strings.TrimSuffix(fields[1], ":")
		if !isLinuxTUNName(ifName) {
			continue
		}
		if fields[2] == "inet" {
			ip := strings.Split(fields[3], "/")[0]
			if !seenIfaces[ifName] {
				seenIfaces[ifName] = true
				data.Interfaces = append(data.Interfaces, model.TUNInterface{
					Name: ifName,
					IPv4: ip,
					Up:   true,
				})
			}
			if isFakeIPPrefix(ip) && !data.FakeIPDetected {
				data.FakeIPDetected = true
				data.FakeIPCIDR = "198.18.0.0/15"
			}
		}
	}

	var hasSplitLow, hasSplitHigh bool
	var splitLowIface, splitHighIface string

	for _, rawLine := range strings.Split(routeOut, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 3 {
			continue
		}
		dest := fields[0]
		dev := extractDevField(fields)
		if dest == "default" && data.DefaultInterface == "" {
			data.DefaultInterface = dev
			if isLinuxTUNName(dev) {
				data.DefaultViaTUN = true
			}
		}
		if dest == "0.0.0.0/1" && isLinuxTUNName(dev) {
			hasSplitLow = true
			splitLowIface = dev
		}
		if dest == "128.0.0.0/1" && isLinuxTUNName(dev) {
			hasSplitHigh = true
			splitHighIface = dev
		}
		if isFakeIPPrefix(dest) && (isLinuxTUNName(dev) || seenIfaces[dev]) {
			data.FakeIPDetected = true
			if data.FakeIPCIDR == "" {
				data.FakeIPCIDR = normalizeFakeIPCIDR(dest)
			}
		}
	}

	if hasSplitLow && hasSplitHigh && splitLowIface == splitHighIface {
		data.SplitDefaultViaTUN = true
		data.DefaultViaTUN = true
		if data.DefaultInterface == "" || !isLinuxTUNName(data.DefaultInterface) {
			data.DefaultInterface = splitLowIface
		}
	}

	data.Active = data.DefaultViaTUN || data.FakeIPDetected
	return data
}

func extractDevField(fields []string) string {
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "dev" {
			return fields[i+1]
		}
	}
	return ""
}

func isLinuxTUNName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasPrefix(lower, "tun") ||
		strings.HasPrefix(lower, "utun") ||
		lower == "meta" ||
		strings.Contains(lower, "mihomo") ||
		strings.Contains(lower, "singbox") ||
		strings.Contains(lower, "sing-box") ||
		strings.Contains(lower, "clash")
}

func isFakeIPPrefix(s string) bool {
	return s == "198.18" || s == "198.19" ||
		strings.HasPrefix(s, "198.18.") || strings.HasPrefix(s, "198.19.") ||
		strings.HasPrefix(s, "198.18/") || strings.HasPrefix(s, "198.19/")
}

func normalizeFakeIPCIDR(s string) string {
	switch s {
	case "198.18.0/15", "198.18.0.0/15", "198.18/15":
		return "198.18.0.0/15"
	case "198.18.0/16", "198.18.0.0/16", "198.18":
		return "198.18.0.0/16"
	default:
		return s
	}
}

func formatTUNDetail(data model.TUNRouteData) string {
	if !data.Active {
		if len(data.Interfaces) > 0 {
			return fmt.Sprintf("inactive (%s present, non-default route)", data.Interfaces[0].Name)
		}
		if data.DefaultInterface != "" {
			return fmt.Sprintf("inactive (default via %s)", data.DefaultInterface)
		}
		return "inactive"
	}
	iface := ""
	if len(data.Interfaces) > 0 {
		iface = data.Interfaces[0].Name
	} else if data.DefaultInterface != "" {
		iface = data.DefaultInterface
	} else {
		iface = "tun"
	}
	if data.FakeIPDetected {
		return fmt.Sprintf("%s active · Fake-IP %s", iface, data.FakeIPCIDR)
	}
	if data.DefaultViaTUN {
		return fmt.Sprintf("%s active (default route)", iface)
	}
	return fmt.Sprintf("%s active", iface)
}
