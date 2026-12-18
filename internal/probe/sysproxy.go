package probe

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

// SysProxyProbe inspects OS-level system proxy settings (macOS scutil or Linux GNOME gsettings).
type SysProxyProbe struct{}

func (SysProxyProbe) Name() string { return "sysproxy" }

func (p SysProxyProbe) Run(ctx context.Context, s sys.System) Result {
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

func (p SysProxyProbe) runDarwin(ctx context.Context, s sys.System) Result {
	res := s.Runner.Run(ctx, "scutil", "--proxy")
	if res.Err != nil || res.ExitCode != 0 {
		detail := "scutil --proxy failed"
		if res.Err != nil {
			detail = fmt.Sprintf("scutil --proxy failed: %v", res.Err)
		}
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusError,
				Detail: detail,
			},
		}
	}

	data := parseScutilProxy(res.Stdout)
	return Result{
		Meta: model.ProbeResult{
			Name:   p.Name(),
			Status: model.ProbeStatusOK,
			Detail: formatSysProxyDetail(data),
		},
		Apply: func(snap *model.Snapshot) {
			snap.SystemProxy = &data
		},
	}
}

func parseScutilProxy(out string) model.SystemProxyData {
	kv := make(map[string]string)
	var exceptions []string

	depth := 0
	inTopExceptions := false

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}

		// Handle closing braces before processing keys.
		if line == "}" {
			if inTopExceptions && depth == 2 {
				inTopExceptions = false
			}
			if depth > 0 {
				depth--
			}
			continue
		}

		// Root `<dict> {` opens depth 1.
		if depth == 0 && strings.HasSuffix(line, "{") {
			depth = 1
			continue
		}

		// Top-level ExceptionsList : <array> { opens depth 2.
		if depth == 1 && strings.HasPrefix(line, "ExceptionsList") && strings.Contains(line, "<array>") && strings.HasSuffix(line, "{") {
			inTopExceptions = true
			depth++
			continue
		}

		// Any nested <dict> or <array> (such as __SCOPED__) increases depth and is ignored for top-level keys.
		if strings.HasSuffix(line, "{") {
			depth++
			continue
		}

		if inTopExceptions && depth == 2 {
			if idx := strings.Index(line, " : "); idx != -1 {
				val := strings.TrimSpace(line[idx+3:])
				if val != "" {
					exceptions = append(exceptions, val)
				}
			}
			continue
		}

		if depth == 1 {
			if idx := strings.Index(line, " : "); idx != -1 {
				key := strings.TrimSpace(line[:idx])
				val := strings.TrimSpace(line[idx+3:])
				kv[key] = val
			}
		}
	}

	data := model.SystemProxyData{
		Backend:        "macOS scutil",
		ExceptionsList: exceptions,
	}

	addEndpoint := func(enableKey, hostKey, portKey, scheme, source string) {
		if kv[enableKey] != "1" {
			return
		}
		host := kv[hostKey]
		port := kv[portKey]
		if host == "" || port == "" || port == "0" {
			return
		}
		raw := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port))
		ep := model.ParseProxyEndpoint(raw, source, "macOS scutil")
		data.Endpoints = append(data.Endpoints, ep)
		data.Enabled = true
	}

	addEndpoint("HTTPEnable", "HTTPProxy", "HTTPPort", "http", "sysproxy:http")
	addEndpoint("HTTPSEnable", "HTTPSProxy", "HTTPSPort", "http", "sysproxy:https")
	addEndpoint("SOCKSEnable", "SOCKSProxy", "SOCKSPort", "socks5", "sysproxy:socks")

	if kv["ProxyAutoConfigEnable"] == "1" {
		data.PACEnabled = true
		data.PACURL = model.StripPACSecrets(kv["ProxyAutoConfigURLString"])
	}

	return data
}

func (p SysProxyProbe) runLinux(ctx context.Context, s sys.System) Result {
	if s.Env != nil {
		if desk, ok := s.Env.LookupEnv("XDG_CURRENT_DESKTOP"); ok && strings.TrimSpace(desk) != "" {
			if !isGNOMEFamilyDesktop(desk) {
				return Result{
					Meta: model.ProbeResult{
						Name:   p.Name(),
						Status: model.ProbeStatusUnavailable,
						Detail: fmt.Sprintf("non-GNOME desktop (%s); only GNOME gsettings is supported", desk),
					},
				}
			}
		}
	}

	if _, err := s.Runner.LookPath("gsettings"); err != nil {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusUnavailable,
				Detail: "gsettings not found (headless or non-GNOME)",
			},
		}
	}

	modeRes := s.Runner.Run(ctx, "gsettings", "get", "org.gnome.system.proxy", "mode")
	if modeRes.Err != nil || modeRes.ExitCode != 0 {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusUnavailable,
				Detail: "gsettings unavailable (no D-Bus session)",
			},
		}
	}

	mode := unquoteGSettings(modeRes.Stdout)
	data := model.SystemProxyData{
		Backend: "Linux gsettings",
	}

	switch mode {
	case "manual":
		readProto := func(schema string) (string, int, bool) {
			hRes := s.Runner.Run(ctx, "gsettings", "get", schema, "host")
			pRes := s.Runner.Run(ctx, "gsettings", "get", schema, "port")
			if hRes.Err != nil || pRes.Err != nil {
				return "", 0, false
			}
			host := unquoteGSettings(hRes.Stdout)
			port, err := strconv.Atoi(strings.TrimSpace(pRes.Stdout))
			if err != nil || host == "" || port <= 0 {
				return "", 0, false
			}
			return host, port, true
		}

		addGSettingsEP := func(host string, port int, scheme, source string) {
			raw := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
			data.Endpoints = append(data.Endpoints, model.ParseProxyEndpoint(raw, source, "Linux gsettings"))
			data.Enabled = true
		}

		httpHost, httpPort, hasHTTP := readProto("org.gnome.system.proxy.http")
		if hasHTTP {
			addGSettingsEP(httpHost, httpPort, "http", "sysproxy:http")
		}

		useSame := false
		sameRes := s.Runner.Run(ctx, "gsettings", "get", "org.gnome.system.proxy", "use-same-proxy")
		if sameRes.Err == nil && strings.TrimSpace(sameRes.Stdout) == "true" {
			useSame = true
		}

		if h, pt, ok := readProto("org.gnome.system.proxy.https"); ok {
			addGSettingsEP(h, pt, "http", "sysproxy:https")
		} else if useSame && hasHTTP {
			addGSettingsEP(httpHost, httpPort, "http", "sysproxy:https")
		}

		if h, pt, ok := readProto("org.gnome.system.proxy.socks"); ok {
			addGSettingsEP(h, pt, "socks5", "sysproxy:socks")
		}

		ignRes := s.Runner.Run(ctx, "gsettings", "get", "org.gnome.system.proxy", "ignore-hosts")
		if ignRes.Err == nil && ignRes.ExitCode == 0 {
			data.ExceptionsList = parseGSettingsStringList(ignRes.Stdout)
		}
	case "auto":
		pacRes := s.Runner.Run(ctx, "gsettings", "get", "org.gnome.system.proxy", "autoconfig-url")
		if pacRes.Err == nil && pacRes.ExitCode == 0 {
			data.PACEnabled = true
			data.PACURL = model.StripPACSecrets(unquoteGSettings(pacRes.Stdout))
		}
	}

	return Result{
		Meta: model.ProbeResult{
			Name:   p.Name(),
			Status: model.ProbeStatusOK,
			Detail: formatSysProxyDetail(data),
		},
		Apply: func(snap *model.Snapshot) {
			snap.SystemProxy = &data
		},
	}
}

func (p SysProxyProbe) runWindows(ctx context.Context, s sys.System) Result {
	res := s.Runner.Run(ctx, "reg", "query", `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`)
	if res.Err != nil || res.ExitCode != 0 {
		detail := "reg query Internet Settings failed"
		if res.Err != nil {
			detail = fmt.Sprintf("reg query Internet Settings failed: %v", res.Err)
		}
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusError,
				Detail: detail,
			},
		}
	}

	data := parseWindowsRegProxy(res.Stdout)
	return Result{
		Meta: model.ProbeResult{
			Name:   p.Name(),
			Status: model.ProbeStatusOK,
			Detail: formatSysProxyDetail(data),
		},
		Apply: func(snap *model.Snapshot) {
			snap.SystemProxy = &data
		},
	}
}

func parseWindowsRegProxy(out string) model.SystemProxyData {
	vals := make(map[string]string)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "HKEY_") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		key := fields[0]
		// Value begins after `REG_SZ` / `REG_DWORD` token (preserving any spaces in value).
		regType := fields[1]
		if !strings.HasPrefix(regType, "REG_") {
			continue
		}
		idx := strings.Index(line, regType)
		if idx == -1 {
			continue
		}
		val := strings.TrimSpace(line[idx+len(regType):])
		vals[key] = val
	}

	data := model.SystemProxyData{
		Backend: "Windows WinINET",
	}

	if override := vals["ProxyOverride"]; override != "" {
		for _, item := range strings.Split(override, ";") {
			t := strings.TrimSpace(item)
			if t != "" {
				data.ExceptionsList = append(data.ExceptionsList, t)
			}
		}
	}

	if pac := strings.TrimSpace(vals["AutoConfigURL"]); pac != "" {
		data.PACEnabled = true
		data.PACURL = model.StripPACSecrets(pac)
	}

	proxyEnable := strings.ToLower(strings.TrimSpace(vals["ProxyEnable"]))
	enabled := proxyEnable == "0x1" || proxyEnable == "1"
	server := strings.TrimSpace(vals["ProxyServer"])
	if enabled && server != "" {
		if strings.Contains(server, "=") {
			for _, part := range strings.Split(server, ";") {
				proto, target, ok := strings.Cut(strings.TrimSpace(part), "=")
				if !ok || strings.TrimSpace(target) == "" {
					continue
				}
				proto = strings.ToLower(strings.TrimSpace(proto))
				target = strings.TrimSpace(target)
				scheme := "http"
				source := "sysproxy:" + proto
				if proto == "socks" {
					scheme = "socks5"
				}
				raw := target
				if !strings.Contains(raw, "://") {
					raw = scheme + "://" + raw
				}
				data.Endpoints = append(data.Endpoints, model.ParseProxyEndpoint(raw, source, "Windows WinINET"))
				data.Enabled = true
			}
		} else {
			raw := server
			if !strings.Contains(raw, "://") {
				raw = "http://" + raw
			}
			data.Endpoints = append(data.Endpoints, model.ParseProxyEndpoint(raw, "sysproxy:http", "Windows WinINET"))
			data.Enabled = true
		}
	}

	return data
}

func isGNOMEFamilyDesktop(desk string) bool {
	low := strings.ToLower(desk)
	for _, token := range []string{"gnome", "ubuntu", "cinnamon", "mate", "budgie", "unity", "pantheon"} {
		if strings.Contains(low, token) {
			return true
		}
	}
	return false
}

func formatSysProxyDetail(data model.SystemProxyData) string {
	switch {
	case data.Enabled && data.PACEnabled:
		return fmt.Sprintf("enabled (%d endpoint(s) + PAC, %s)", len(data.Endpoints), data.Backend)
	case data.Enabled:
		return fmt.Sprintf("enabled (%d endpoint(s), %s)", len(data.Endpoints), data.Backend)
	case data.PACEnabled:
		return fmt.Sprintf("PAC enabled (%s)", data.Backend)
	default:
		return fmt.Sprintf("disabled (%s)", data.Backend)
	}
}

func unquoteGSettings(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	return s
}

func parseGSettingsStringList(s string) []string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	var out []string
	for _, part := range parts {
		item := unquoteGSettings(part)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}
