package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

// ToolchainsProbe inspects read-only proxy configs for npm/pnpm, Docker CLI, and pip.
type ToolchainsProbe struct{}

func (ToolchainsProbe) Name() string { return "toolchains" }

func (ToolchainsProbe) Run(_ context.Context, s sys.System) Result {
	data := &model.ToolConfigData{}
	homeDir := ""
	if s.FS != nil {
		homeDir, _ = s.FS.UserHomeDir()
	}

	collectNPMAndPNPM(s, homeDir, data)
	collectDockerProxy(s, homeDir, data)
	collectPipProxy(s, homeDir, data)

	for _, e := range data.Entries {
		data.Endpoints = append(data.Endpoints, e.Endpoint)
	}

	detail := "checked npm, docker, pip"
	if len(data.Entries) > 0 {
		detail = fmt.Sprintf("checked npm, docker, pip (%d configured)", len(data.Entries))
	}

	return Result{
		Meta: model.ProbeResult{
			Name:   "toolchains",
			Status: model.ProbeStatusOK,
			Detail: detail,
		},
		Apply: func(snap *model.Snapshot) {
			snap.ToolConfig = data
		},
	}
}

func collectNPMAndPNPM(s sys.System, homeDir string, data *model.ToolConfigData) {
	if s.Env != nil {
		npmEnvKeys := []string{
			"NPM_CONFIG_PROXY",
			"npm_config_proxy",
			"NPM_CONFIG_HTTPS_PROXY",
			"npm_config_https_proxy",
		}
		for _, k := range npmEnvKeys {
			if val, ok := s.Env.LookupEnv(k); ok {
				if clean := cleanToolProxyValue(val); clean != "" {
					origin := "env:" + k
					ep := model.ParseProxyEndpoint(clean, "tool:npm:"+k, origin)
					data.Entries = append(data.Entries, model.ToolProxyEntry{
						Tool:     "npm",
						Key:      k,
						Origin:   origin,
						Endpoint: ep,
					})
				}
			}
		}
	}

	if s.FS == nil {
		return
	}

	var npmPaths []string
	if s.Env != nil {
		if uc, ok := s.Env.LookupEnv("NPM_CONFIG_USERCONFIG"); ok && strings.TrimSpace(uc) != "" {
			npmPaths = append(npmPaths, strings.TrimSpace(uc))
		}
	}
	if homeDir != "" {
		npmPaths = append(npmPaths, filepath.Join(homeDir, ".npmrc"))
	}
	for _, p := range dedupePaths(npmPaths) {
		raw, err := s.FS.ReadFile(p)
		if err != nil {
			continue
		}
		for _, e := range parseINIProxyFile(string(raw), p, "npm", map[string]bool{
			"proxy":       true,
			"https-proxy": true,
		}) {
			data.Entries = append(data.Entries, e)
		}
	}

	var pnpmPaths []string
	if s.Env != nil {
		if xdg, ok := s.Env.LookupEnv("XDG_CONFIG_HOME"); ok && strings.TrimSpace(xdg) != "" {
			pnpmPaths = append(pnpmPaths, filepath.Join(strings.TrimSpace(xdg), "pnpm", "rc"))
		}
	}
	if homeDir != "" {
		pnpmPaths = append(pnpmPaths, filepath.Join(homeDir, ".config", "pnpm", "rc"))
	}
	for _, p := range dedupePaths(pnpmPaths) {
		raw, err := s.FS.ReadFile(p)
		if err != nil {
			continue
		}
		for _, e := range parseINIProxyFile(string(raw), p, "pnpm", map[string]bool{
			"proxy":       true,
			"https-proxy": true,
		}) {
			data.Entries = append(data.Entries, e)
		}
	}
}

type dockerConfigJSON struct {
	Proxies map[string]struct {
		HTTPProxy  string `json:"httpProxy"`
		HTTPSProxy string `json:"httpsProxy"`
	} `json:"proxies"`
}

func collectDockerProxy(s sys.System, homeDir string, data *model.ToolConfigData) {
	if s.FS == nil {
		return
	}
	cfgPath := ""
	if s.Env != nil {
		if dc, ok := s.Env.LookupEnv("DOCKER_CONFIG"); ok && strings.TrimSpace(dc) != "" {
			cfgPath = filepath.Join(strings.TrimSpace(dc), "config.json")
		}
	}
	if cfgPath == "" && homeDir != "" {
		cfgPath = filepath.Join(homeDir, ".docker", "config.json")
	}
	if cfgPath == "" {
		return
	}

	raw, err := s.FS.ReadFile(cfgPath)
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return
	}

	var cfg dockerConfigJSON
	if err := json.Unmarshal(raw, &cfg); err != nil || len(cfg.Proxies) == 0 {
		return
	}

	profiles := make([]string, 0, len(cfg.Proxies))
	for name := range cfg.Proxies {
		profiles = append(profiles, name)
	}
	sort.Strings(profiles)

	for _, name := range profiles {
		p := cfg.Proxies[name]
		if val := cleanToolProxyValue(p.HTTPProxy); val != "" {
			key := fmt.Sprintf("proxies.%s.httpProxy", name)
			ep := model.ParseProxyEndpoint(val, "tool:docker:"+name+".httpProxy", cfgPath)
			data.Entries = append(data.Entries, model.ToolProxyEntry{
				Tool:     "docker",
				Key:      key,
				Origin:   cfgPath,
				Endpoint: ep,
			})
		}
		if val := cleanToolProxyValue(p.HTTPSProxy); val != "" {
			key := fmt.Sprintf("proxies.%s.httpsProxy", name)
			ep := model.ParseProxyEndpoint(val, "tool:docker:"+name+".httpsProxy", cfgPath)
			data.Entries = append(data.Entries, model.ToolProxyEntry{
				Tool:     "docker",
				Key:      key,
				Origin:   cfgPath,
				Endpoint: ep,
			})
		}
	}
}

func collectPipProxy(s sys.System, homeDir string, data *model.ToolConfigData) {
	if s.Env != nil {
		if val, ok := s.Env.LookupEnv("PIP_PROXY"); ok {
			if clean := cleanToolProxyValue(val); clean != "" {
				origin := "env:PIP_PROXY"
				ep := model.ParseProxyEndpoint(clean, "tool:pip:PIP_PROXY", origin)
				data.Entries = append(data.Entries, model.ToolProxyEntry{
					Tool:     "pip",
					Key:      "PIP_PROXY",
					Origin:   origin,
					Endpoint: ep,
				})
			}
		}
	}

	if s.FS == nil {
		return
	}

	var pipPaths []string
	if s.Env != nil {
		if pcf, ok := s.Env.LookupEnv("PIP_CONFIG_FILE"); ok && strings.TrimSpace(pcf) != "" {
			pipPaths = append(pipPaths, strings.TrimSpace(pcf))
		}
	}
	if homeDir != "" {
		pipPaths = append(pipPaths,
			filepath.Join(homeDir, ".config", "pip", "pip.conf"),
			filepath.Join(homeDir, ".pip", "pip.conf"),
			filepath.Join(homeDir, "pip", "pip.ini"),
		)
	}
	for _, p := range dedupePaths(pipPaths) {
		raw, err := s.FS.ReadFile(p)
		if err != nil {
			continue
		}
		for _, e := range parseINIProxyFile(string(raw), p, "pip", map[string]bool{
			"proxy": true,
		}) {
			data.Entries = append(data.Entries, e)
		}
	}
}

func parseINIProxyFile(content, filePath, tool string, allowedKeys map[string]bool) []model.ToolProxyEntry {
	var out []model.ToolProxyEntry
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eqIdx])
		lowKey := strings.ToLower(key)
		if !allowedKeys[lowKey] {
			continue
		}
		val := cleanToolProxyValue(line[eqIdx+1:])
		if val == "" {
			continue
		}
		origin := fmt.Sprintf("%s:%d", filePath, i+1)
		ep := model.ParseProxyEndpoint(val, fmt.Sprintf("tool:%s:%s", tool, lowKey), origin)
		out = append(out, model.ToolProxyEntry{
			Tool:     tool,
			Key:      lowKey,
			Origin:   origin,
			Endpoint: ep,
		})
	}
	return out
}

func cleanToolProxyValue(raw string) string {
	v := strings.TrimSpace(raw)
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			v = strings.TrimSpace(v[1 : len(v)-1])
		}
	}
	low := strings.ToLower(v)
	if v == "" || low == "null" || low == "false" || low == "none" {
		return ""
	}
	return v
}

func dedupePaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		clean := filepath.Clean(p)
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, p)
	}
	return out
}
