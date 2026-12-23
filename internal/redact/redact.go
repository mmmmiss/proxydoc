package redact

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
)

// Options configures report redaction behavior.
type Options struct {
	HomeDir string
}

var (
	unixHomeRe      = regexp.MustCompile(`/(?:Users|home)/[^/\s:,"']+`)
	winHomeRe       = regexp.MustCompile(`[A-Za-z]:[/\\]Users[/\\][^/\\\s:,"']+`)
	urlCredRe       = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`)
	ipv4Re          = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	ipv6Re          = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}`)
	urlHostRe       = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://(?:<REDACTED>@)?)([A-Za-z0-9.-]+)`)
	noProxyAssignRe = regexp.MustCompile(`(?i)\b(no_proxy)=("([^"]*)"|'([^']*)'|([^\s]+))`)
	bareInternalRe  = regexp.MustCompile(`(?i)\b(?:\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)*\.(?:internal|corp|local|lan|home|intranet|svc|cluster\.local)\b`)
)

var publicDevDomains = map[string]bool{
	"github.com":         true,
	"gitlab.com":         true,
	"bitbucket.org":      true,
	"google.com":         true,
	"googleapis.com":     true,
	"npmjs.org":          true,
	"registry.npmjs.org": true,
	"pypi.org":           true,
	"golang.org":         true,
	"proxy.golang.org":   true,
	"pkg.go.dev":         true,
	"docker.io":          true,
	"crates.io":          true,
	"brew.sh":            true,
	"cloudflare.com":     true,
	"apple.com":          true,
	"microsoft.com":      true,
}

var internalSuffixes = []string{
	".internal",
	".corp",
	".local",
	".lan",
	".home",
	".intranet",
	".svc",
	".cluster.local",
}

// RedactReport returns a deep-copied, redacted Report safe for public sharing.
func RedactReport(r model.Report, opts Options) model.Report {
	out := r
	out.Redacted = true

	if r.Snapshot.Probes != nil {
		out.Snapshot.Probes = make(map[string]model.ProbeResult, len(r.Snapshot.Probes))
		for k, v := range r.Snapshot.Probes {
			v.Detail = redactText(v.Detail, opts)
			out.Snapshot.Probes[k] = v
		}
	}

	if r.Snapshot.SystemProxy != nil {
		sp := *r.Snapshot.SystemProxy
		sp.PACURL = redactURLString(sp.PACURL, opts)
		sp.Endpoints = redactEndpoints(sp.Endpoints, opts)
		if sp.ExceptionsList != nil {
			ex := make([]string, len(sp.ExceptionsList))
			for i, item := range sp.ExceptionsList {
				ex[i] = redactHostOrCIDR(item)
			}
			sp.ExceptionsList = ex
		}
		out.Snapshot.SystemProxy = &sp
	}

	if r.Snapshot.TUNRoute != nil {
		tr := *r.Snapshot.TUNRoute
		tr.DefaultInterface = redactIPToken(tr.DefaultInterface)
		if tr.Interfaces != nil {
			ifaces := make([]model.TUNInterface, len(tr.Interfaces))
			for i, iface := range tr.Interfaces {
				iface.IPv4 = redactIPToken(iface.IPv4)
				ifaces[i] = iface
			}
			tr.Interfaces = ifaces
		}
		out.Snapshot.TUNRoute = &tr
	}

	if r.Snapshot.ShellEnv != nil {
		se := *r.Snapshot.ShellEnv
		se.Endpoints = redactEndpoints(se.Endpoints, opts)
		se.NoProxy = redactNoProxyList(se.NoProxy)
		se.NoProxyLC = redactNoProxyList(se.NoProxyLC)
		se.NoProxyUC = redactNoProxyList(se.NoProxyUC)
		if se.Vars != nil {
			vars := make([]model.EnvVarEntry, len(se.Vars))
			for i, v := range se.Vars {
				v.Origin = redactHomePaths(v.Origin, opts.HomeDir)
				if v.Endpoint != nil {
					ep := redactEndpoint(*v.Endpoint, opts)
					v.Endpoint = &ep
					v.Value = ep.Raw
				} else if strings.EqualFold(v.Key, "no_proxy") {
					v.Value = redactNoProxyList(v.Value)
				} else {
					v.Value = redactText(v.Value, opts)
				}
				vars[i] = v
			}
			se.Vars = vars
		}
		out.Snapshot.ShellEnv = &se
	}

	if r.Snapshot.GitConfig != nil {
		gc := *r.Snapshot.GitConfig
		gc.Endpoints = redactEndpoints(gc.Endpoints, opts)
		if gc.Entries != nil {
			entries := make([]model.GitProxyEntry, len(gc.Entries))
			for i, e := range gc.Entries {
				e.FilePath = redactHomePaths(e.FilePath, opts.HomeDir)
				e.Key = redactGitKey(e.Key, opts)
				e.Endpoint = redactEndpoint(e.Endpoint, opts)
				entries[i] = e
			}
			gc.Entries = entries
		}
		out.Snapshot.GitConfig = &gc
	}

	if r.Snapshot.ToolConfig != nil {
		tc := *r.Snapshot.ToolConfig
		tc.Endpoints = redactEndpoints(tc.Endpoints, opts)
		if tc.Entries != nil {
			entries := make([]model.ToolProxyEntry, len(tc.Entries))
			for i, e := range tc.Entries {
				e.Origin = redactHomePaths(e.Origin, opts.HomeDir)
				e.Endpoint = redactEndpoint(e.Endpoint, opts)
				entries[i] = e
			}
			tc.Entries = entries
		}
		out.Snapshot.ToolConfig = &tc
	}

	if r.Findings != nil {
		findings := make([]model.Finding, len(r.Findings))
		for i, f := range r.Findings {
			f.RootCause = redactText(f.RootCause, opts)
			if f.Evidence != nil {
				ev := make([]string, len(f.Evidence))
				for j, line := range f.Evidence {
					ev[j] = redactText(line, opts)
				}
				f.Evidence = ev
			}
			if f.FixCommands != nil {
				cmds := make([]string, len(f.FixCommands))
				for j, cmd := range f.FixCommands {
					cmds[j] = redactText(cmd, opts)
				}
				f.FixCommands = cmds
			}
			findings[i] = f
		}
		out.Findings = findings
	}

	return out
}

func redactEndpoints(eps []model.ProxyEndpoint, opts Options) []model.ProxyEndpoint {
	if eps == nil {
		return nil
	}
	out := make([]model.ProxyEndpoint, len(eps))
	for i, ep := range eps {
		out[i] = redactEndpoint(ep, opts)
	}
	return out
}

func redactEndpoint(ep model.ProxyEndpoint, opts Options) model.ProxyEndpoint {
	out := ep
	out.Origin = redactHomePaths(out.Origin, opts.HomeDir)
	if strings.HasPrefix(out.Source, "git:") {
		out.Source = "git:" + redactGitKey(strings.TrimPrefix(out.Source, "git:"), opts)
	} else {
		out.Source = redactText(out.Source, opts)
	}
	out.Raw = redactURLString(out.Raw, opts)
	if out.Host != "" {
		out.Host = redactHost(out.Host)
	}
	if out.DialError != "" {
		out.DialError = redactText(out.DialError, opts)
	}
	if out.Reachable != nil {
		b := *out.Reachable
		out.Reachable = &b
	}
	return out
}

func redactGitKey(key string, opts Options) string {
	if strings.HasSuffix(key, ".proxy") {
		prefix := strings.TrimSuffix(key, ".proxy")
		return redactText(prefix, opts) + ".proxy"
	}
	return redactText(key, opts)
}

func redactURLString(raw string, opts Options) string {
	if raw == "" {
		return ""
	}
	s := redactHomePaths(raw, opts.HomeDir)
	s = model.StripPACSecrets(s)

	hasScheme := strings.Contains(s, "://")
	toParse := s
	if !hasScheme {
		toParse = "http://" + s
	}
	u, err := url.Parse(toParse)
	if err != nil {
		return redactText(s, opts)
	}
	host := u.Hostname()
	if host != "" {
		redactedHost := redactHost(host)
		if redactedHost != host {
			if port := u.Port(); port != "" {
				u.Host = redactedHost + ":" + port
			} else {
				u.Host = redactedHost
			}
		}
	}
	res := u.String()
	if !hasScheme {
		res = strings.TrimPrefix(res, "http://")
	}
	res = strings.ReplaceAll(res, "%3CREDACTED%3E", "<REDACTED>")
	res = strings.ReplaceAll(res, "%3CREDACTED_HOST%3E", "<REDACTED_HOST>")
	res = strings.ReplaceAll(res, "%3CREDACTED_IP%3E", "<REDACTED_IP>")
	res = strings.ReplaceAll(res, "%3CREDACTED_QUERY%3E", "<REDACTED_QUERY>")
	return res
}

func redactText(s string, opts Options) string {
	if s == "" {
		return ""
	}
	out := redactHomePaths(s, opts.HomeDir)
	out = urlCredRe.ReplaceAllString(out, "${1}<REDACTED>@")
	out = noProxyAssignRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := noProxyAssignRe.FindStringSubmatch(m)
		if len(sub) < 6 {
			return m
		}
		key := sub[1]
		if sub[3] != "" {
			return key + `="` + redactNoProxyList(sub[3]) + `"`
		}
		if sub[4] != "" {
			return key + `='` + redactNoProxyList(sub[4]) + `'`
		}
		return key + "=" + redactNoProxyList(sub[5])
	})
	out = urlHostRe.ReplaceAllStringFunc(out, func(m string) string {
		parts := urlHostRe.FindStringSubmatch(m)
		if len(parts) != 3 {
			return m
		}
		return parts[1] + redactHost(parts[2])
	})
	out = bareInternalRe.ReplaceAllString(out, "<REDACTED_HOST>")
	out = ipv4Re.ReplaceAllStringFunc(out, redactIPToken)
	out = ipv6Re.ReplaceAllStringFunc(out, redactIPv6Token)
	return out
}

func redactIPv6Token(tok string) string {
	clean := strings.Trim(tok, "[]")
	addr, err := netip.ParseAddr(clean)
	if err != nil || !addr.Is6() {
		return tok
	}
	if addr.IsLoopback() {
		return tok
	}
	return "<REDACTED_IP>"
}

func redactHomePaths(s, homeDir string) string {
	if s == "" {
		return ""
	}
	out := winHomeRe.ReplaceAllString(s, "~")
	out = unixHomeRe.ReplaceAllString(out, "~")
	if homeDir != "" {
		normHome := strings.TrimRight(strings.ReplaceAll(homeDir, "\\", "/"), "/")
		winHome := strings.TrimRight(strings.ReplaceAll(homeDir, "/", "\\"), "\\")
		if winHome != "" {
			out = strings.ReplaceAll(out, winHome, "~")
		}
		if normHome != "" {
			out = strings.ReplaceAll(out, normHome, "~")
		}
	}
	out = strings.ReplaceAll(out, `~\`, "~/")
	return out
}

func redactNoProxyList(val string) string {
	if strings.TrimSpace(val) == "" {
		return val
	}
	parts := strings.Split(val, ",")
	for i, part := range parts {
		parts[i] = redactHostOrCIDR(strings.TrimSpace(part))
	}
	return strings.Join(parts, ",")
}

func redactHostOrCIDR(item string) string {
	if item == "" {
		return ""
	}
	if strings.Contains(item, "/") {
		prefix, err := netip.ParsePrefix(item)
		if err == nil {
			addr := prefix.Addr()
			if addr.IsLoopback() || isFakeIPAddr(addr) {
				return item
			}
			if addr.Is4() && isPrivateIPv4(addr) {
				b := addr.As4()
				return itoaByte(b[0]) + ".x.x.x"
			}
			return "<REDACTED_IP>"
		}
	}
	return redactHost(item)
}

func redactHost(host string) string {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	low := strings.ToLower(h)
	if low == "" || low == "localhost" || low == "<redacted_host>" || low == "<redacted_ip>" {
		return host
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return redactAddr(addr)
	}
	if isPublicDevDomain(low) {
		return host
	}
	for _, suf := range internalSuffixes {
		if strings.HasSuffix(low, suf) || strings.HasPrefix(low, "*"+suf) {
			return "<REDACTED_HOST>"
		}
	}
	if strings.Contains(low, ".") {
		return "<REDACTED_HOST>"
	}
	return host
}

func isPublicDevDomain(low string) bool {
	trimmed := strings.TrimPrefix(low, "*.")
	if publicDevDomains[trimmed] {
		return true
	}
	for dom := range publicDevDomains {
		if strings.HasSuffix(trimmed, "."+dom) {
			return true
		}
	}
	return false
}

func redactIPToken(tok string) string {
	addr, err := netip.ParseAddr(tok)
	if err != nil {
		return tok
	}
	return redactAddr(addr)
}

func redactAddr(addr netip.Addr) string {
	if addr.IsLoopback() || isFakeIPAddr(addr) {
		return addr.String()
	}
	if addr.Is4() && isPrivateIPv4(addr) {
		b := addr.As4()
		return itoaByte(b[0]) + ".x.x.x"
	}
	return "<REDACTED_IP>"
}

func isFakeIPAddr(addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	b := addr.As4()
	return b[0] == 198 && (b[1] == 18 || b[1] == 19)
}

func isPrivateIPv4(addr netip.Addr) bool {
	b := addr.As4()
	if b[0] == 10 {
		return true
	}
	if b[0] == 172 && b[1] >= 16 && b[1] <= 31 {
		return true
	}
	if b[0] == 192 && b[1] == 168 {
		return true
	}
	if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
		return true
	}
	return false
}

func itoaByte(b byte) string {
	if b == 0 {
		return "0"
	}
	var buf [3]byte
	i := len(buf)
	for b > 0 {
		i--
		buf[i] = '0' + b%10
		b /= 10
	}
	return string(buf[i:])
}
