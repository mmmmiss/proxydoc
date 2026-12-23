package model

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Severity represents the diagnostic severity of a finding or overall report.
type Severity string

const (
	SeverityOK       Severity = "OK"
	SeverityWarn     Severity = "WARN"
	SeverityConflict Severity = "CONFLICT"
)

// ProbeStatus represents the execution outcome of a single read-only probe.
type ProbeStatus string

const (
	ProbeStatusOK          ProbeStatus = "ok"
	ProbeStatusUnsupported ProbeStatus = "unsupported"
	ProbeStatusUnavailable ProbeStatus = "unavailable"
	ProbeStatusError       ProbeStatus = "error"
)

// DialStatus classifies the result of a local TCP probe to a loopback proxy port.
type DialStatus string

const (
	DialStatusUnknown   DialStatus = ""
	DialStatusListening DialStatus = "listening"
	DialStatusRefused   DialStatus = "refused"
	DialStatusTimeout   DialStatus = "timeout"
	DialStatusError     DialStatus = "error"
)

var (
	stripCredRe    = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`)
	bareCredRe     = regexp.MustCompile(`^[^/\s@:]+:[^/\s@]+@(.+)$`)
	tokenSegmentRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,}$`)
)

// StripURLCredentials replaces embedded user:pass@ or user@ credentials with <REDACTED>@.
func StripURLCredentials(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		return stripCredRe.ReplaceAllString(s, "${1}<REDACTED>@")
	}
	if m := bareCredRe.FindStringSubmatch(s); m != nil {
		return "<REDACTED>@" + m[1]
	}
	return s
}

// StripPACSecrets strips URL credentials, query strings, fragments, and long token-like path segments from PAC URLs.
func StripPACSecrets(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		s := StripURLCredentials(trimmed)
		if idx := strings.IndexByte(s, '?'); idx != -1 {
			return s[:idx] + "?<REDACTED_QUERY>"
		}
		return s
	}
	hasUser := u.User != nil
	u.User = nil
	hasQuery := u.RawQuery != "" || strings.Contains(trimmed, "?")
	u.RawQuery = ""
	u.Fragment = ""
	if u.Path != "" {
		segs := strings.Split(u.Path, "/")
		for i, seg := range segs {
			if tokenSegmentRe.MatchString(seg) {
				segs[i] = "<REDACTED>"
			}
		}
		u.Path = strings.Join(segs, "/")
	}
	res := u.String()
	res = strings.ReplaceAll(res, "%3CREDACTED%3E", "<REDACTED>")
	if hasUser && u.Scheme != "" {
		res = strings.Replace(res, u.Scheme+"://", u.Scheme+"://<REDACTED>@", 1)
	}
	if hasQuery {
		res += "?<REDACTED_QUERY>"
	}
	return res
}

// ProxyEndpoint represents a normalized proxy configuration discovered from any layer.
type ProxyEndpoint struct {
	Raw        string     `json:"raw"`
	Scheme     string     `json:"scheme,omitempty"`
	Host       string     `json:"host,omitempty"`
	Port       int        `json:"port,omitempty"`
	HasAuth    bool       `json:"has_auth,omitempty"`
	Source     string     `json:"source"`
	Origin     string     `json:"origin,omitempty"`
	Reachable  *bool      `json:"reachable,omitempty"`
	DialStatus DialStatus `json:"dial_status,omitempty"`
	DialError  string     `json:"dial_error,omitempty"`
}

// ParseProxyEndpoint normalizes a raw proxy URL or host:port string into a ProxyEndpoint.
// Plaintext credentials are stripped immediately so they never persist in memory or JSON output.
func ParseProxyEndpoint(raw, source, origin string) ProxyEndpoint {
	trimmed := strings.TrimSpace(raw)
	ep := ProxyEndpoint{
		Raw:    StripURLCredentials(trimmed),
		Source: source,
		Origin: origin,
	}
	if trimmed == "" {
		return ep
	}

	hasScheme := strings.Contains(trimmed, "://")
	toParse := trimmed
	if !hasScheme {
		toParse = "http://" + trimmed
	}

	u, err := url.Parse(toParse)
	if err != nil {
		return ep
	}

	if hasScheme {
		ep.Scheme = strings.ToLower(u.Scheme)
	}
	ep.HasAuth = u.User != nil
	ep.Host = strings.ToLower(u.Hostname())
	if portStr := u.Port(); portStr != "" {
		if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
			ep.Port = p
		}
	}
	return ep
}

// Normalized returns a canonical representation without credentials or trailing slashes
// for deterministic equality comparisons across layers and environment variables.
func (p ProxyEndpoint) Normalized() string {
	if p.Host == "" {
		return strings.TrimRight(strings.TrimSpace(p.Raw), "/")
	}
	hostPart := p.Host
	if strings.Contains(hostPart, ":") {
		hostPart = "[" + hostPart + "]"
	}
	var sb strings.Builder
	if p.Scheme != "" {
		sb.WriteString(strings.ToLower(p.Scheme))
		sb.WriteString("://")
	}
	sb.WriteString(hostPart)
	if p.Port > 0 {
		sb.WriteByte(':')
		sb.WriteString(strconv.Itoa(p.Port))
	}
	return sb.String()
}

// IsLoopback reports whether the endpoint host targets the local loopback interface.
func (p ProxyEndpoint) IsLoopback() bool {
	h := strings.TrimSpace(strings.ToLower(p.Host))
	if h == "" {
		return false
	}
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

// SameLoopbackTarget reports whether two endpoints target the same port and host,
// treating localhost, 127.0.0.1, and ::1 as equivalent loopback targets.
func (p ProxyEndpoint) SameLoopbackTarget(other ProxyEndpoint) bool {
	if p.Port <= 0 || p.Port != other.Port {
		return false
	}
	if p.IsLoopback() && other.IsLoopback() {
		return true
	}
	return p.Host != "" && p.Host == other.Host
}

// Addr returns the host:port string suitable for net.Dialer, or empty if incomplete.
func (p ProxyEndpoint) Addr() string {
	if p.Host == "" || p.Port <= 0 {
		return ""
	}
	return net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

// DisplayURL returns a compact representation of the endpoint with credentials stripped.
func (p ProxyEndpoint) DisplayURL() string {
	if p.HasAuth && p.Host != "" {
		scheme := p.Scheme
		if scheme == "" {
			scheme = "http"
		}
		if p.Port > 0 {
			return fmt.Sprintf("%s://<REDACTED>@%s", scheme, net.JoinHostPort(p.Host, strconv.Itoa(p.Port)))
		}
		return fmt.Sprintf("%s://<REDACTED>@%s", scheme, p.Host)
	}
	if p.Raw != "" {
		return StripURLCredentials(p.Raw)
	}
	return p.Normalized()
}

// ProbeResult records the status and timing metadata of a single probe execution.
type ProbeResult struct {
	Name       string      `json:"name"`
	Status     ProbeStatus `json:"status"`
	Detail     string      `json:"detail,omitempty"`
	DurationMs int64       `json:"duration_ms"`
}

// SystemProxyData holds OS-level proxy settings (macOS scutil or Linux GNOME gsettings).
type SystemProxyData struct {
	Backend        string          `json:"backend"`
	Enabled        bool            `json:"enabled"`
	PACEnabled     bool            `json:"pac_enabled,omitempty"`
	PACURL         string          `json:"pac_url,omitempty"`
	Endpoints      []ProxyEndpoint `json:"endpoints,omitempty"`
	ExceptionsList []string        `json:"exceptions_list,omitempty"`
}

// TUNInterface describes a virtual tunnel network interface.
type TUNInterface struct {
	Name string `json:"name"`
	IPv4 string `json:"ipv4,omitempty"`
	Up   bool   `json:"up"`
}

// TUNRouteData describes active TUN interfaces, Fake-IP ranges, and default route takeover.
type TUNRouteData struct {
	Active             bool           `json:"active"`
	Interfaces         []TUNInterface `json:"interfaces,omitempty"`
	DefaultViaTUN      bool           `json:"default_via_tun"`
	DefaultInterface   string         `json:"default_interface,omitempty"`
	FakeIPDetected     bool           `json:"fake_ip_detected"`
	FakeIPCIDR         string         `json:"fake_ip_cidr,omitempty"`
	SplitDefaultViaTUN bool           `json:"split_default_via_tun,omitempty"`
	IsWSL2             bool           `json:"is_wsl2,omitempty"`
}

// EnvVarEntry records a single proxy-related environment variable and its traced RC origin.
type EnvVarEntry struct {
	Key      string         `json:"key"`
	Value    string         `json:"value"`
	Endpoint *ProxyEndpoint `json:"endpoint,omitempty"`
	Origin   string         `json:"origin,omitempty"`
}

// ShellEnvData holds process proxy environment variables and NO_PROXY values.
type ShellEnvData struct {
	Vars      []EnvVarEntry   `json:"vars,omitempty"`
	Endpoints []ProxyEndpoint `json:"endpoints,omitempty"`
	NoProxy   string          `json:"no_proxy,omitempty"`
	NoProxyLC string          `json:"no_proxy_lc,omitempty"`
	NoProxyUC string          `json:"no_proxy_uc,omitempty"`
}

// GitProxyEntry records a single proxy entry from git config -z --show-origin.
type GitProxyEntry struct {
	Key        string        `json:"key"`
	Scope      string        `json:"scope"`
	FilePath   string        `json:"file_path"`
	IsIncluded bool          `json:"is_included,omitempty"`
	Disabled   bool          `json:"disabled,omitempty"`
	Endpoint   ProxyEndpoint `json:"endpoint"`
}

// GitConfigData holds all Git proxy configurations discovered.
type GitConfigData struct {
	Entries   []GitProxyEntry `json:"entries,omitempty"`
	Endpoints []ProxyEndpoint `json:"endpoints,omitempty"`
}

// ToolProxyEntry records a proxy setting discovered from a developer toolchain config (npm, pnpm, Docker, pip).
type ToolProxyEntry struct {
	Tool     string        `json:"tool"`
	Key      string        `json:"key"`
	Origin   string        `json:"origin"`
	Endpoint ProxyEndpoint `json:"endpoint"`
}

// ToolConfigData holds proxy settings discovered across developer toolchain configs.
type ToolConfigData struct {
	Entries   []ToolProxyEntry `json:"entries,omitempty"`
	Endpoints []ProxyEndpoint  `json:"endpoints,omitempty"`
}

// Snapshot captures the complete read-only system state collected by all probes.
type Snapshot struct {
	Probes      map[string]ProbeResult `json:"probes"`
	SystemProxy *SystemProxyData       `json:"system_proxy,omitempty"`
	TUNRoute    *TUNRouteData          `json:"tun_route,omitempty"`
	ShellEnv    *ShellEnvData          `json:"shell_env,omitempty"`
	GitConfig   *GitConfigData         `json:"git_config,omitempty"`
	ToolConfig  *ToolConfigData        `json:"tool_config,omitempty"`
}

// Finding represents a single deterministic rule violation or warning.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	RootCause   string   `json:"root_cause"`
	Evidence    []string `json:"evidence,omitempty"`
	FixCommands []string `json:"fix_commands,omitempty"`
}

// Summary aggregates the overall health status and finding counts.
type Summary struct {
	Status        Severity `json:"status"`
	ConflictCount int      `json:"conflict_count"`
	WarnCount     int      `json:"warn_count"`
}

// Report is the top-level diagnostic output returned by proxydoc.
type Report struct {
	Version    string    `json:"version"`
	OS         string    `json:"os"`
	Arch       string    `json:"arch"`
	DurationMs int64     `json:"duration_ms"`
	Redacted   bool      `json:"redacted"`
	Summary    Summary   `json:"summary"`
	Snapshot   Snapshot  `json:"snapshot"`
	Findings   []Finding `json:"findings"`
}
