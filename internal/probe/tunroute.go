package probe

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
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
	case "windows":
		return p.runWindows(ctx, s)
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
	data.IsWSL2 = detectWSL2(s.FS)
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

func detectWSL2(fs sys.FS) bool {
	if fs == nil {
		return false
	}
	b, err := fs.ReadFile("/proc/version")
	if err != nil {
		return false
	}
	low := strings.ToLower(string(b))
	return strings.Contains(low, "microsoft") && (strings.Contains(low, "wsl2") || strings.Contains(low, "microsoft-standard"))
}

var winIfaceLineRe = regexp.MustCompile(`^\s*\d+\.\.\..*\.{3,}\s*(.+?)\s*$`)

func (p TUNRouteProbe) runWindows(ctx context.Context, s sys.System) Result {
	res := s.Runner.Run(ctx, "route", "print", "-4")
	if res.Err != nil || res.ExitCode != 0 {
		detail := "route print -4 failed"
		if res.Err != nil {
			detail = fmt.Sprintf("route print -4 failed: %v", res.Err)
		}
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusError,
				Detail: detail,
			},
		}
	}

	data := parseWindowsRoutePrint(res.Stdout)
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

func parseWindowsRoutePrint(out string) model.TUNRouteData {
	data := model.TUNRouteData{}

	var tunAdapterName string
	for _, rawLine := range strings.Split(out, "\n") {
		if m := winIfaceLineRe.FindStringSubmatch(rawLine); m != nil {
			name := strings.TrimSpace(m[1])
			if isWindowsProxyTUNAdapter(name) && tunAdapterName == "" {
				tunAdapterName = name
			}
		}
	}

	bestMetric := -1
	bestDefaultIP := ""
	var splitLowIP, splitHighIP string

	for _, rawLine := range strings.Split(out, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 5 {
			continue
		}
		dest, mask, ifaceIP, metricStr := fields[0], fields[1], fields[3], fields[4]
		if _, err := netip.ParseAddr(dest); err != nil {
			continue
		}
		if _, err := netip.ParseAddr(mask); err != nil {
			continue
		}
		if _, err := netip.ParseAddr(ifaceIP); err != nil {
			continue
		}
		metric, err := strconv.Atoi(metricStr)
		if err != nil {
			continue
		}

		if dest == "0.0.0.0" && mask == "0.0.0.0" {
			if bestMetric == -1 || metric < bestMetric {
				bestMetric = metric
				bestDefaultIP = ifaceIP
			}
		}
		if dest == "0.0.0.0" && mask == "128.0.0.0" {
			splitLowIP = ifaceIP
		}
		if dest == "128.0.0.0" && mask == "128.0.0.0" {
			splitHighIP = ifaceIP
		}
		if isFakeIPPrefix(dest) {
			data.FakeIPDetected = true
			if mask == "255.254.0.0" {
				data.FakeIPCIDR = "198.18.0.0/15"
			} else if mask == "255.255.0.0" {
				data.FakeIPCIDR = "198.18.0.0/16"
			} else if data.FakeIPCIDR == "" {
				data.FakeIPCIDR = dest
			}
		}
	}

	if bestDefaultIP != "" {
		data.DefaultInterface = bestDefaultIP
		if isFakeIPPrefix(bestDefaultIP) {
			data.DefaultViaTUN = true
			data.FakeIPDetected = true
			if data.FakeIPCIDR == "" {
				data.FakeIPCIDR = "198.18.0.0/15"
			}
		}
	}

	if splitLowIP != "" && splitLowIP == splitHighIP && (isFakeIPPrefix(splitLowIP) || tunAdapterName != "") {
		data.SplitDefaultViaTUN = true
		data.DefaultViaTUN = true
		data.DefaultInterface = splitLowIP
	}

	if (data.DefaultViaTUN || data.FakeIPDetected) && tunAdapterName != "" {
		ip := bestDefaultIP
		if splitLowIP != "" {
			ip = splitLowIP
		}
		data.Interfaces = append(data.Interfaces, model.TUNInterface{
			Name: tunAdapterName,
			IPv4: ip,
			Up:   true,
		})
	} else if data.DefaultViaTUN && bestDefaultIP != "" {
		data.Interfaces = append(data.Interfaces, model.TUNInterface{
			Name: "wintun",
			IPv4: bestDefaultIP,
			Up:   true,
		})
	}

	data.Active = data.DefaultViaTUN || data.FakeIPDetected
	return data
}

func isWindowsProxyTUNAdapter(name string) bool {
	low := strings.ToLower(name)
	for _, kw := range []string{"wintun", "meta", "mihomo", "clash", "sing-box", "singbox", "flclash", "nekobox"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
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
