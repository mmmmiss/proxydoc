package probe

import (
	"context"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

var proxyEnvKeys = []string{
	"http_proxy",
	"HTTP_PROXY",
	"https_proxy",
	"HTTPS_PROXY",
	"all_proxy",
	"ALL_PROXY",
	"no_proxy",
	"NO_PROXY",
}

var rcFiles = []string{
	".zshenv",
	".profile",
	".bash_profile",
	".bashrc",
	".zshrc",
}

var rcExportRe = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$`)

// ShellEnvProbe inspects proxy environment variables and traces their static RC file origins.
type ShellEnvProbe struct{}

func (ShellEnvProbe) Name() string { return "shellenv" }

func (p ShellEnvProbe) Run(_ context.Context, s sys.System) Result {
	// Build a case-sensitive map from Environ() so lowercase/uppercase pairs
	// are both preserved even on case-insensitive platforms like Windows.
	envMap := make(map[string]string)
	for _, entry := range s.Env.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			envMap[k] = v
		}
	}

	origins := traceRCOrigins(s.FS)
	data := model.ShellEnvData{}

	for _, key := range proxyEnvKeys {
		val, ok := envMap[key]
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		origin := matchOrigin(origins, key, val)

		if strings.EqualFold(key, "no_proxy") {
			if key == "no_proxy" {
				data.NoProxyLC = val
			} else {
				data.NoProxyUC = val
			}
			if data.NoProxy == "" || key == "NO_PROXY" {
				data.NoProxy = val
			}
			data.Vars = append(data.Vars, model.EnvVarEntry{
				Key:    key,
				Value:  val,
				Origin: origin,
			})
			continue
		}

		ep := model.ParseProxyEndpoint(val, "env:"+key, origin)
		data.Endpoints = append(data.Endpoints, ep)
		data.Vars = append(data.Vars, model.EnvVarEntry{
			Key:      key,
			Value:    ep.Raw,
			Endpoint: &ep,
			Origin:   origin,
		})
	}

	detail := "no proxy vars set"
	if len(data.Vars) > 0 {
		detail = fmt.Sprintf("%d var(s) set", len(data.Vars))
	}

	return Result{
		Meta: model.ProbeResult{
			Name:   p.Name(),
			Status: model.ProbeStatusOK,
			Detail: detail,
		},
		Apply: func(snap *model.Snapshot) {
			snap.ShellEnv = &data
		},
	}
}

type rcMatch struct {
	key    string
	value  string
	origin string
}

func traceRCOrigins(fs sys.FS) []rcMatch {
	if fs == nil {
		return nil
	}
	home, err := fs.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}

	var matches []rcMatch
	for _, rc := range rcFiles {
		fullPath := joinHomePath(home, rc)
		content, err := fs.ReadFile(fullPath)
		if err != nil {
			continue
		}
		lines := strings.Split(string(content), "\n")
		for idx, rawLine := range lines {
			line := strings.TrimSpace(rawLine)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			m := rcExportRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			key := m[1]
			if !isProxyEnvKey(key) {
				continue
			}
			val := cleanShellValue(m[2])
			matches = append(matches, rcMatch{
				key:    key,
				value:  val,
				origin: fmt.Sprintf("~/%s:%d", rc, idx+1),
			})
		}
	}
	return matches
}

func joinHomePath(home, name string) string {
	if strings.Contains(home, "/") && !strings.Contains(home, "\\") {
		return strings.TrimRight(home, "/") + "/" + name
	}
	return filepath.Join(home, name)
}

func isProxyEnvKey(key string) bool {
	for _, k := range proxyEnvKeys {
		if k == key {
			return true
		}
	}
	return false
}

func cleanShellValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') {
		q := s[0]
		if end := strings.IndexByte(s[1:], q); end != -1 {
			return s[1 : 1+end]
		}
	}
	if idx := strings.Index(s, " #"); idx != -1 {
		s = strings.TrimSpace(s[:idx])
	}
	return strings.Trim(s, `"'`)
}

func matchOrigin(matches []rcMatch, key, val string) string {
	strippedVal := model.StripURLCredentials(val)
	normVal := model.ParseProxyEndpoint(val, "", "").Normalized()

	for i := len(matches) - 1; i >= 0; i-- {
		if matches[i].key != key {
			continue
		}
		if matches[i].value == val || model.StripURLCredentials(matches[i].value) == strippedVal {
			return matches[i].origin
		}
		if !strings.EqualFold(key, "no_proxy") {
			if model.ParseProxyEndpoint(matches[i].value, "", "").Normalized() == normVal && normVal != "" {
				return matches[i].origin
			}
		}
	}
	return ""
}
