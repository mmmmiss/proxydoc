package probe

import (
	"context"
	"fmt"
	"strings"

	"github.com/mmmmiss/proxydoc/internal/model"
	"github.com/mmmmiss/proxydoc/internal/sys"
)

// GitConfigProbe inspects Git proxy settings via NUL-delimited `git config -z --show-origin --show-scope`.
type GitConfigProbe struct{}

func (GitConfigProbe) Name() string { return "gitconfig" }

func (p GitConfigProbe) Run(ctx context.Context, s sys.System) Result {
	if _, err := s.Runner.LookPath("git"); err != nil {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusUnavailable,
				Detail: "git binary not found",
			},
		}
	}

	hasScope := true
	// Note: Git uses POSIX ERE (not PCRE), so (?i) is invalid and causes exit code 6.
	// -z outputs NUL-delimited fields with `\n` separating key from value, safely handling spaces and special characters.
	res := s.Runner.Run(ctx, "git", "config", "-z", "--show-origin", "--show-scope", "--get-regexp", `^(http|https)(\..+)?\.proxy$`)
	if res.ExitCode == 129 {
		// Fallback for Git < 2.26 that lacks --show-scope.
		hasScope = false
		res = s.Runner.Run(ctx, "git", "config", "-z", "--show-origin", "--get-regexp", `^(http|https)(\..+)?\.proxy$`)
	}

	if res.ExitCode == 1 && strings.TrimSpace(res.Stdout) == "" {
		empty := model.GitConfigData{}
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusOK,
				Detail: "no proxy configured",
			},
			Apply: func(snap *model.Snapshot) {
				snap.GitConfig = &empty
			},
		}
	}

	if res.Err != nil && res.ExitCode != 0 {
		return Result{
			Meta: model.ProbeResult{
				Name:   p.Name(),
				Status: model.ProbeStatusError,
				Detail: fmt.Sprintf("git config failed (exit %d): %v", res.ExitCode, res.Err),
			},
		}
	}

	data := parseGitConfigNull(res.Stdout, hasScope)
	detail := "no proxy configured"
	if len(data.Entries) > 0 {
		detail = fmt.Sprintf("%d proxy entry(s)", len(data.Entries))
	}

	return Result{
		Meta: model.ProbeResult{
			Name:   p.Name(),
			Status: model.ProbeStatusOK,
			Detail: detail,
		},
		Apply: func(snap *model.Snapshot) {
			snap.GitConfig = &data
		},
	}
}

func parseGitConfigNull(out string, hasScope bool) model.GitConfigData {
	var data model.GitConfigData
	if out == "" {
		return data
	}

	// If callers provide non-NUL line-based output (e.g. legacy test fixture), handle gracefully.
	if !strings.ContainsRune(out, '\x00') {
		return parseGitConfigLines(out)
	}

	tokens := strings.Split(out, "\x00")
	if len(tokens) > 0 && tokens[len(tokens)-1] == "" {
		tokens = tokens[:len(tokens)-1]
	}

	step := 2
	if hasScope {
		step = 3
	}

	for i := 0; i+step-1 < len(tokens); i += step {
		var scope, originPart, kvPart string
		if hasScope {
			scope = strings.TrimSpace(tokens[i])
			originPart = strings.TrimSpace(tokens[i+1])
			kvPart = tokens[i+2]
		} else {
			originPart = strings.TrimSpace(tokens[i])
			kvPart = tokens[i+1]
		}

		filePath := strings.TrimPrefix(originPart, "file:")
		key, val, _ := strings.Cut(kvPart, "\n")
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" {
			continue
		}

		if scope == "" {
			scope = inferGitScope(filePath)
		}
		included := isIncludedGitConfig(scope, filePath)

		if val == "" {
			data.Entries = append(data.Entries, model.GitProxyEntry{
				Key:        key,
				Scope:      scope,
				FilePath:   filePath,
				IsIncluded: included,
				Disabled:   true,
				Endpoint:   model.ProxyEndpoint{Source: "git:" + key, Origin: filePath},
			})
			continue
		}

		ep := model.ParseProxyEndpoint(val, "git:"+key, filePath)
		data.Entries = append(data.Entries, model.GitProxyEntry{
			Key:        key,
			Scope:      scope,
			FilePath:   filePath,
			IsIncluded: included,
			Endpoint:   ep,
		})
		data.Endpoints = append(data.Endpoints, ep)
	}

	return data
}

func parseGitConfigLines(out string) model.GitConfigData {
	var data model.GitConfigData
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		var scope, originPart, kvPart string
		switch len(parts) {
		case 3:
			scope = strings.TrimSpace(parts[0])
			originPart = strings.TrimSpace(parts[1])
			kvPart = parts[2]
		case 2:
			originPart = strings.TrimSpace(parts[0])
			kvPart = parts[1]
		default:
			continue
		}
		filePath := strings.TrimPrefix(originPart, "file:")
		key, val, _ := strings.Cut(strings.TrimSpace(kvPart), " ")
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "" {
			continue
		}
		if scope == "" {
			scope = inferGitScope(filePath)
		}
		included := isIncludedGitConfig(scope, filePath)
		if val == "" {
			data.Entries = append(data.Entries, model.GitProxyEntry{
				Key:        key,
				Scope:      scope,
				FilePath:   filePath,
				IsIncluded: included,
				Disabled:   true,
				Endpoint:   model.ProxyEndpoint{Source: "git:" + key, Origin: filePath},
			})
			continue
		}
		ep := model.ParseProxyEndpoint(val, "git:"+key, filePath)
		data.Entries = append(data.Entries, model.GitProxyEntry{
			Key:        key,
			Scope:      scope,
			FilePath:   filePath,
			IsIncluded: included,
			Endpoint:   ep,
		})
		data.Endpoints = append(data.Endpoints, ep)
	}
	return data
}

func inferGitScope(filePath string) string {
	norm := strings.ReplaceAll(filePath, "\\", "/")
	if strings.Contains(norm, "/.git/worktrees/") || strings.HasSuffix(norm, "/config.worktree") {
		return "worktree"
	}
	if strings.Contains(norm, "/.git/config") || strings.HasSuffix(norm, ".git/config") {
		return "local"
	}
	if strings.HasPrefix(norm, "/etc/") || strings.Contains(norm, "/etc/gitconfig") {
		return "system"
	}
	return "global"
}

func isIncludedGitConfig(scope, filePath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(filePath, "\\", "/"))
	switch scope {
	case "global":
		return !strings.HasSuffix(norm, "/.gitconfig") && !strings.HasSuffix(norm, "/git/config")
	case "local":
		return !strings.HasSuffix(norm, "/.git/config") && norm != ".git/config"
	case "worktree":
		return !strings.HasSuffix(norm, "/config.worktree") && norm != "config.worktree"
	case "system":
		return !strings.HasSuffix(norm, "/etc/gitconfig") && norm != "/etc/gitconfig"
	default:
		return false
	}
}
